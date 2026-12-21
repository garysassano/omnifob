//! GitHub accounts: one token per account, which gh and other tools get as
//! `GH_TOKEN` and `GITHUB_TOKEN`, and git through `fob git-credential`.
//!
//! OAuth app tokens do not expire unless the app opts into expiring tokens (in
//! which case eight-hour tokens renew automatically via their refresh token),
//! and personal access tokens expire on the schedule chosen when created. The
//! account's `username` is configured on the integration and checked against
//! `GET /user` at sign-in, and its organisations come from each sync, for
//! choosing an account by the repository a command names.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::config::{
    Config, GitHubConfig, GitHubOauthApp, GitHubSignIn, GitHubTokenKind, Integration, scope_granted,
};
use crate::http::Limit;
use crate::listing::{Entries, Listed, MAX_PAGES, Pages};
use crate::providers::device::{self, Attempt, Poll, PollError, Slot};
use crate::providers::sign_in;
use crate::{Credentials, Error, Profile, Result, Target, store};

const API: &str = "https://api.github.com";
const WEB: &str = "https://github.com";

/// What every token asks for: gh's minimum (`repo`, `read:org`, `gist`)
/// and `workflow`, which pushing a change to a workflow file needs. An
/// integration's `extra_scopes` come after them.
const SCOPES: &[&str] = &["repo", "read:org", "gist", "workflow"];

/// The scopes `config`'s token asks for: [`SCOPES`], then its
/// `extra_scopes` that are not among them.
fn scopes(config: &GitHubConfig) -> Vec<&str> {
    let mut scopes = SCOPES.to_vec();
    for extra in &config.extra_scopes {
        if !scopes.contains(&extra.as_str()) {
            scopes.push(extra);
        }
    }
    scopes
}

// Keep account key enrollment separate from credentials handed to tools.
// Check the reported grants too: removing extra_scopes leaves a token intact.
fn check_agent_scopes(scopes: &[String]) -> anyhow::Result<()> {
    if crate::Context::current().agent().is_some()
        && ["write:ssh_signing_key", "write:public_key", "write:gpg_key"]
            .iter()
            .any(|wanted| scope_granted(scopes, wanted))
    {
        return Err(crate::Coded::new(crate::Code::NotOpenToAgents,
            "GitHub key management is not open to agents. Ask the user to replace the token with one without write or admin access to SSH or GPG keys").into());
    }
    Ok(())
}

/// The hosts whose git credentials are a github.com account's: gists are
/// git repositories too.
const GIT_HOSTS: &[&str] = &["github.com", "gist.github.com"];

/// The variables the token is exported as: gh prefers `GH_TOKEN`, most
/// other tools read `GITHUB_TOKEN`.
const TOKEN_VARS: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN"];

/// GitHub's page for a new classic personal access token; the scopes to
/// tick and the note are added per integration.
const NEW_CLASSIC_TOKEN_URL: &str = "https://github.com/settings/tokens/new";

/// The repository permissions a fine-grained token gets for what gh and
/// git do day to day: push and pull, pull requests, issues, and reading
/// runs and checks. `metadata` is required of every token. Editing workflow
/// files (`workflows`) is left out; tick it on the page when needed.
pub const FINE_GRAINED_PERMISSIONS: &[(&str, &str)] = &[
    ("contents", "write"),
    ("pull_requests", "write"),
    ("issues", "write"),
    ("metadata", "read"),
    ("actions", "read"),
    ("checks", "read"),
    ("statuses", "read"),
];

/// Days a fine-grained token lasts unless changed on the page.
const FINE_GRAINED_DAYS: u32 = 30;

/// The page `fob login` opens to create the token for `integration`, with
/// the form filled in: for a fine-grained token its name, owner, expiry and
/// the permissions above (GitHub takes them as query parameters; which
/// repositories it reaches is chosen on the page), or a classic token's
/// scopes and a note naming the integration and account, so tokens for
/// several accounts can be told apart on GitHub.
pub fn new_token_url(integration: &str, config: &GitHubConfig) -> String {
    use crate::oauth::percent_encode;
    if config.token_kind() == GitHubTokenKind::Classic {
        let note = format!("omnifob {integration} ({})", config.username);
        return format!(
            "{NEW_CLASSIC_TOKEN_URL}?scopes={}&description={}",
            scopes(config).join(","),
            percent_encode(&note)
        );
    }
    // GitHub takes names of up to 40 characters.
    let name: String = format!("omnifob {integration}").chars().take(40).collect();
    let mut url = format!(
        "https://github.com/settings/personal-access-tokens/new?name={}&description={}&expires_in={FINE_GRAINED_DAYS}",
        percent_encode(&name),
        percent_encode("gh and git through fob")
    );
    if let Some(owner) = &config.owner {
        url.push_str(&format!("&target_name={}", percent_encode(owner)));
    }
    for (permission, level) in FINE_GRAINED_PERMISSIONS {
        url.push_str(&format!("&{permission}={level}"));
    }
    url
}

/// The profile leaf of every GitHub account.
const LEAF: &str = "github";

/// The REST API's base URL; the context's `github_api` endpoint replaces it.
pub(super) fn api_base() -> String {
    crate::Context::current()
        .endpoints()
        .github_api
        .as_deref()
        .unwrap_or(API)
        .trim_end_matches('/')
        .to_string()
}

/// github.com's base URL for OAuth; the context's `github_web` replaces it.
pub(super) fn web_base() -> String {
    crate::Context::current()
        .endpoints()
        .github_web
        .as_deref()
        .unwrap_or(WEB)
        .trim_end_matches('/')
        .to_string()
}

pub(super) fn token_key(integration: &str) -> String {
    format!("github/{integration}/token")
}

pub(super) fn pending_key(integration: &str) -> String {
    format!("github/{integration}/pending")
}

/// The keychain keys of an integration's sign-in, the sign-in first: the
/// token and any device sign-in waiting to be approved.
pub fn keys(integration: &str) -> Vec<String> {
    vec![token_key(integration), pending_key(integration)]
}

/// GitHub CLI's OAuth app, as `oauthClientID` in gh's
/// `internal/authflow/flow.go`; device flow enabled (checked 2026-12-02).
pub const GITHUB_CLI_CLIENT_ID: &str = "178c6fc778ccc68e1d6a";

/// Git Credential Manager's GitHub OAuth app, as `OAuthClientId` in its
/// `src/GitHub/GitHubConstants.cs`; device flow enabled (checked
/// 2026-12-02).
pub const GIT_CREDENTIAL_MANAGER_CLIENT_ID: &str = "0120e057bd645470c1ed";

/// The client ID of the OAuth app `fob login` signs in through: GitHub
/// CLI's or Git Credential Manager's, or the integration's own `client_id`,
/// which is `None` until it is registered. omnifob ships no app of its own,
/// so that no one person's app is between every user and GitHub.
pub fn client_id(config: &GitHubConfig) -> Option<&str> {
    match config.oauth_app() {
        GitHubOauthApp::GithubCli => Some(GITHUB_CLI_CLIENT_ID),
        GitHubOauthApp::GitCredentialManager => Some(GIT_CREDENTIAL_MANAGER_CLIENT_ID),
        GitHubOauthApp::Own => config.client_id.as_deref(),
    }
}

/// GitHub's form for registering an OAuth app on the account the browser
/// is signed in as.
pub const NEW_OAUTH_APP_URL: &str = "https://github.com/settings/applications/new";

/// What to enter in [`NEW_OAUTH_APP_URL`]'s form for account `username`.
/// GitHub shows an app's name and owner (`omnifob by <username>`) when
/// someone approves it, and organisations list the apps their members use,
/// so the name says what the program is, for an organisation deciding
/// whether to approve it, and the homepage is the account's own profile, so
/// nothing ties the account to the user's other accounts. The device flow
/// never uses the redirect URI, but the form requires one. Token expiry
/// stays unticked until a live sign-in confirms the renewal (#127).
pub fn oauth_app_fields(username: &str) -> [(&'static str, String); 6] {
    [
        ("Application name", "omnifob".to_string()),
        ("Homepage URL", format!("https://github.com/{username}")),
        ("Redirect URI", "http://127.0.0.1/".to_string()),
        ("Allow wildcard matching", "unticked".to_string()),
        ("Enable Device Flow", "ticked".to_string()),
        ("Expire user access tokens", "unticked".to_string()),
    ]
}

/// [`NEW_OAUTH_APP_URL`] with [`oauth_app_fields`]' name, homepage and
/// callback URL as `oauth_application[...]` parameters, the names of the
/// form's own fields, for GitHub to fill in where it takes them, and Enable
/// Device Flow ticked. The form cannot be made to untick wildcard matching
/// and token expiry while keeping the redirect URI it requires
/// (docs/providers/github.md has what was tried).
pub fn new_oauth_app_url(username: &str) -> String {
    use crate::oauth::percent_encode;
    let [(_, name), (_, homepage), (_, callback), ..] = oauth_app_fields(username);
    format!(
        "{NEW_OAUTH_APP_URL}?oauth_application%5Bname%5D={}&oauth_application%5Burl%5D={}&oauth_application%5Bcallback_url%5D={}&oauth_application%5Bdevice_flow_enabled%5D=1",
        percent_encode(&name),
        percent_encode(&homepage),
        percent_encode(&callback)
    )
}

/// The client ID of the OAuth app `integration` signs in through, or an
/// error that says how to register one.
fn require_client_id<'a>(integration: &str, config: &'a GitHubConfig) -> anyhow::Result<&'a str> {
    match config.sign_in {
        GitHubSignIn::Oauth => {}
        GitHubSignIn::Token => bail!(
            "'{integration}' signs in with a pasted token (sign_in = \"token\"), not through an OAuth app; run `fob login {integration}`, or pass the token with --token-stdin or --from-clipboard"
        ),
    }
    client_id(config).with_context(|| {
        format!(
            "'{integration}' signs in through an OAuth app of its own (oauth_app = \"own\"), and has no client_id yet: run `fob login {integration}` in a terminal, which walks you through registering it, or register one at {NEW_OAUTH_APP_URL} while signed in to GitHub as {} (with Enable Device Flow ticked and Expire user access tokens unticked) and set its client_id in [integrations.{integration}]; or remove oauth_app to sign in through GitHub CLI's app",
            config.username
        )
    })
}

/// What a device sign-in was started with.
#[derive(Serialize, Deserialize)]
struct App {
    client_id: String,
    #[serde(default)]
    expiring_tokens: bool,
}

/// Where to approve a device sign-in.
#[derive(Debug, Clone)]
pub struct DeviceStart {
    pub url: String,
    pub user_code: String,
    pub expires_at: jiff::Timestamp,
}

/// Asks GitHub for a device code for `client_id`.
async fn start_device(
    client_id: &str,
    config: &GitHubConfig,
) -> anyhow::Result<(Attempt<App>, DeviceStart)> {
    #[derive(Deserialize)]
    struct DeviceCode {
        device_code: String,
        user_code: String,
        verification_uri: String,
        expires_in: u64,
        #[serde(default)]
        interval: Option<u64>,
    }
    check_agent_scopes(&config.extra_scopes)?;
    let mut scope = scopes(config);
    // Not a scope GitHub lists on the token: it asks for one that expires
    // and comes with a refresh token.
    if config.expiring_tokens {
        scope.push("offline_access");
    }
    let response = crate::http::client()
        .post(format!("{}/login/device/code", web_base()))
        .header("Accept", "application/json")
        .form(&[("client_id", client_id), ("scope", &scope.join(" "))])
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach GitHub: {}", e.without_url()))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("GitHub knows no OAuth app with client ID {client_id}");
    }
    if !status.is_success() {
        bail!("GitHub answered {status} when starting the sign-in");
    }
    let text = crate::http::text(response, Limit::Small).await?;
    let device: DeviceCode = serde_json::from_str(&text).map_err(|_| {
        // GitHub answers 200 with an error object, as for a device flow
        // that is not enabled on the app.
        let detail = serde_json::from_str::<OAuthError>(&text)
            .map(|e| e.describe())
            .unwrap_or_else(|_| "an answer omnifob does not understand".to_string());
        anyhow::anyhow!("GitHub refused to start the sign-in: {detail}")
    })?;
    check_verification_uri(&device.verification_uri)?;
    let app = App {
        client_id: client_id.to_string(),
        expiring_tokens: config.expiring_tokens,
    };
    let pending = Attempt::new(
        app,
        device.device_code,
        device.interval.unwrap_or(5),
        i64::try_from(device.expires_in).unwrap_or(i64::MAX),
    );
    let start = DeviceStart {
        url: device.verification_uri,
        user_code: device.user_code,
        expires_at: pending.expires_at,
    };
    Ok((pending, start))
}

/// Checks that a device sign-in's `verification_uri` is a web URL pointing at
/// github.com (or the configured `github_web` origin in tests), so a tampered
/// response cannot send the OS opener to another scheme or host.
fn check_verification_uri(uri: &str) -> anyhow::Result<()> {
    crate::config::check_web_url(uri)?;
    let parsed = reqwest::Url::parse(uri)?;
    let is_github = parsed.scheme() == "https"
        && parsed.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("github.com") || h.eq_ignore_ascii_case("www.github.com")
        });
    if is_github {
        return Ok(());
    }
    if let Ok(base) = reqwest::Url::parse(&web_base())
        && parsed.origin() == base.origin()
    {
        return Ok(());
    }
    bail!(
        "GitHub returned an unexpected verification URL: {}://{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or_default()
    )
}

#[derive(Deserialize)]
struct OAuthError {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

impl OAuthError {
    fn describe(&self) -> String {
        match &self.error_description {
            Some(d) => format!("{d} ({})", self.error),
            None => self.error.clone(),
        }
    }
}

/// What an approved device sign-in gives: the token, and its expiry and
/// refresh token when the OAuth app has expiring user tokens. Not `Debug`.
struct Approved {
    token: String,
    expires_at: Option<jiff::Timestamp>,
    refresh: Option<Refresh>,
}

/// Polls until the device sign-in is approved, or its code expires.
async fn poll_device(pending: &Attempt<App>) -> std::result::Result<Approved, PollError> {
    device::poll(pending, async || {
        poll_once(pending).await.unwrap_or_else(Poll::Failed)
    })
    .await
}

async fn poll_once(pending: &Attempt<App>) -> anyhow::Result<Poll<Approved>> {
    #[derive(Deserialize)]
    struct Reply {
        #[serde(default)]
        access_token: Option<String>,
        #[serde(default)]
        expires_in: Option<i64>,
        #[serde(default)]
        refresh_token: Option<String>,
        #[serde(default)]
        refresh_token_expires_in: Option<i64>,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        error_description: Option<String>,
        #[serde(default)]
        interval: Option<u64>,
    }
    let response = crate::http::client()
        .post(format!("{}/login/oauth/access_token", web_base()))
        .header("Accept", "application/json")
        .form(&[
            ("client_id", pending.source.client_id.as_str()),
            ("device_code", pending.device_code.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ])
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("could not reach GitHub")?;
    let status = response.status();
    if !status.is_success() {
        let message = format!("GitHub answered {status} while waiting for the sign-in");
        return Err(crate::http::answered(status, message));
    }
    let reply: Reply = crate::http::json(response, Limit::Small)
        .await
        .context("reading GitHub's answer to the sign-in")?;
    let refused = |why: String| Ok(Poll::Refused(anyhow::anyhow!(why)));
    match reply.error.as_deref() {
        None => {
            let Some(token) = reply.access_token.filter(|t| !t.is_empty()) else {
                return refused("GitHub approved the sign-in without a token".into());
            };
            let from_now = |secs: Option<i64>| {
                jiff::Timestamp::now()
                    .saturating_add(jiff::SignedDuration::from_secs(secs?))
                    .ok()
            };
            // An OAuth app with "Expire user access tokens" gives an
            // eight-hour token and a refresh token, which renews it without
            // the client secret, as for a GitHub App.
            let refresh = reply
                .refresh_token
                .filter(|t| !t.is_empty())
                .map(|token| Refresh {
                    token,
                    expires_at: from_now(reply.refresh_token_expires_in),
                });
            Ok(Poll::Approved(Approved {
                token,
                expires_at: from_now(reply.expires_in),
                refresh,
            }))
        }
        Some("authorization_pending") => Ok(Poll::Pending),
        // GitHub says how long to wait from now on.
        Some("slow_down") => Ok(Poll::SlowDown(reply.interval.map(Duration::from_secs))),
        Some("expired_token") => refused("the sign-in code expired before it was approved".into()),
        Some("access_denied") => refused("the sign-in was cancelled on GitHub".into()),
        Some(error) => {
            let error = OAuthError {
                error: error.to_string(),
                error_description: reply.error_description,
            };
            refused(format!("GitHub refused the sign-in: {}", error.describe()))
        }
    }
}

/// Signs in with the device flow in one go: `prompt` shows where to approve
/// it, then the approved token is checked and stored as [`login`] does.
pub async fn device_login(
    integration: &str,
    config: &GitHubConfig,
    prompt: impl FnOnce(&DeviceStart),
) -> anyhow::Result<Account> {
    let client_id = require_client_id(integration, config)?;
    let (pending, start) = start_device(client_id, config).await?;
    prompt(&start);
    let approved = poll_device(&pending).await?;
    keep_token(integration, config, approved, || Ok(())).await
}

/// Starts a device sign-in and keeps it for [`finish_device_login`], so the
/// code can be shown and the process end while the person approves it.
pub async fn start_device_login(
    integration: &str,
    config: &GitHubConfig,
) -> anyhow::Result<DeviceStart> {
    let client_id = require_client_id(integration, config)?;
    let (pending, start) = start_device(client_id, config).await?;
    let key = pending_key(integration);
    Slot::new(integration, &key).keep(&pending).await?;
    Ok(start)
}

/// Waits for the sign-in [`start_device_login`] started, then checks and
/// stores the token as [`login`] does. The started sign-in is over once
/// approved, refused or expired, and can be waited for again after another
/// failure.
pub async fn finish_device_login(
    integration: &str,
    config: &GitHubConfig,
) -> anyhow::Result<Account> {
    let key = pending_key(integration);
    let slot = Slot::new(integration, &key);
    let pending = slot
        .started(|app: &App| {
            if Some(app.client_id.as_str()) != client_id(config) {
                Some("through another OAuth app")
            } else if app.expiring_tokens != config.expiring_tokens {
                Some("with a different token-expiry setting")
            } else {
                None
            }
        })
        .await?;
    let polled = poll_device(&pending).await;
    slot.finish(pending, polled, async |approved, pending| {
        keep_token(integration, config, approved, || slot.take(pending)).await
    })
    .await
}

/// Not `Debug`: it holds the token.
#[derive(Serialize, Deserialize)]
pub(super) struct Stored {
    pub(super) token: String,
    pub(super) login: String,
    /// The OAuth scopes GitHub reported for the token; none for a
    /// fine-grained token, which has permissions instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) scopes: Option<Vec<String>>,
    /// When the token expires, as GitHub reported it; none for a token
    /// without an expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) expires_at: Option<jiff::Timestamp>,
    /// The refresh token of an OAuth app with expiring user tokens, which
    /// renews the token and is replaced each time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) refresh_expires_at: Option<jiff::Timestamp>,
    /// How this token was obtained (`oauth`, `token`, or `app`).
    pub(super) sign_in: GitHubSignIn,
    /// The OAuth app `client_id` used for `sign_in = "oauth"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) client_id: Option<String>,
}

/// Who a token acts as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub login: String,
    /// `None` for a fine-grained token.
    pub scopes: Option<Vec<String>>,
    /// When the token expires, when it does and GitHub says so.
    pub expires_at: Option<jiff::Timestamp>,
    /// What kind of token it is, from its prefix: "fine-grained token",
    /// "GitHub App token", ...
    pub kind: &'static str,
}

/// The kind of a GitHub token, from the prefix GitHub gives each kind.
fn token_kind(token: &str) -> &'static str {
    match token {
        t if t.starts_with("github_pat_") => "fine-grained token",
        t if t.starts_with("ghu_") => "GitHub App token",
        t if t.starts_with("gho_") => "OAuth token",
        t if t.starts_with("ghp_") => "classic token",
        _ => "token",
    }
}

impl Account {
    /// "octocat with scopes repo, read:org", for messages.
    pub fn describe(&self) -> String {
        let what = match &self.scopes {
            Some(scopes) if scopes.is_empty() => format!("{} with no scopes", self.login),
            Some(scopes) => format!("{} with scopes {}", self.login, scopes.join(", ")),
            None => format!("{} ({})", self.login, self.kind),
        };
        match self.expires_at {
            Some(at) => format!("{what}, until {}", at.strftime("%Y-%m-%d %H:%M UTC")),
            None => what,
        }
    }
}

/// What GitHub said about a token.
enum Answer {
    Account(Account),
    /// 401: the token is not valid (anymore).
    Rejected,
}

pub(super) fn request(url: &str, token: &str) -> reqwest::RequestBuilder {
    crate::http::client()
        .get(url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
}

/// Asks GitHub whom `token` acts as (`GET /user`).
async fn whoami(token: &str) -> anyhow::Result<Answer> {
    let url = format!("{}/user", api_base());
    let response = request(&url, token)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach GitHub: {}", e.without_url()))?;
    let status = response.status();
    match status.as_u16() {
        _ if status.is_success() => {}
        401 => return Ok(Answer::Rejected),
        403 => {
            let rate_limited = response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                == Some("0")
                || response.headers().contains_key("retry-after");
            if rate_limited {
                bail!("GitHub rate-limited the request (403); try again later");
            }
            bail!(
                "the token may not read its own account (403 from GitHub): it is not a user's token, such as a GitHub App's installation token; sign in with a user's token"
            );
        }
        500.. => bail!("could not check the token: GitHub answered {status}; try again later"),
        _ => bail!("could not check the token: GitHub answered {status}"),
    }
    let scopes = response
        .headers()
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .map(|v| -> Vec<String> {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        // GitHub App and fine-grained tokens send the header empty: they
        // have permissions, not scopes.
        .filter(|scopes| {
            !scopes.is_empty() || matches!(token_kind(token), "classic token" | "OAuth token")
        });
    let expires_at = response
        .headers()
        .get("github-authentication-token-expiration")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_expiration);
    #[derive(Deserialize)]
    struct User {
        login: String,
    }
    let user: User = crate::http::json(response, Limit::Small)
        .await
        .context("reading GitHub's answer about the token's account")?;
    Ok(Answer::Account(Account {
        login: user.login,
        scopes,
        expires_at,
        kind: token_kind(token),
    }))
}

/// The time in GitHub's `GitHub-Authentication-Token-Expiration` header,
/// as `2026-12-31 08:00:00 UTC` or with a numeric offset (`+0100`).
fn parse_expiration(value: &str) -> Option<jiff::Timestamp> {
    let value = value.trim();
    if let Some(civil) = value.strip_suffix(" UTC") {
        return civil
            .parse::<jiff::civil::DateTime>()
            .ok()?
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .ok()
            .map(|z| z.timestamp());
    }
    jiff::fmt::strtime::parse("%Y-%m-%d %H:%M:%S %z", value)
        .ok()?
        .to_timestamp()
        .ok()
}

/// When `integration`'s sign-in ends, if it does, and whether it renews
/// until then: while the refresh token of an OAuth app with expiring user
/// tokens is still valid, it renews automatically; once the refresh token
/// itself has expired, it cannot renew and reports as expired.
pub fn sign_in_ends(integration: &str) -> anyhow::Result<Option<(jiff::Timestamp, bool)>> {
    let now = jiff::Timestamp::now();
    Ok(
        store::get::<Stored>(&token_key(integration))?.and_then(|s| match s.refresh_token {
            Some(_) => s
                .refresh_expires_at
                .map(|at| (at, at > now))
                .or_else(|| s.expires_at.map(|at| (at, true))),
            None => s.expires_at.map(|at| (at, false)),
        }),
    )
}

/// The organisations the token's account belongs to (`GET /user/orgs`):
/// all of them with `read:org`, else only those whose membership is public.
async fn orgs(token: &str) -> anyhow::Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Org {
        login: String,
    }
    impl Listed for Org {
        fn id(&self) -> &str {
            &self.login
        }
    }
    const PER_PAGE: usize = 100;
    let pages = Pages::new("listing the account's organisations");
    let mut all = Entries::new();
    for page in 1..=MAX_PAGES {
        let url = format!("{}/user/orgs?per_page={PER_PAGE}&page={page}", api_base());
        let response = request(&url, token)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("could not reach GitHub: {}", e.without_url()))?;
        let status = response.status();
        if !status.is_success() {
            bail!("GitHub answered {status} when listing the account's organisations");
        }
        let orgs: Vec<Org> = crate::http::json(response, Limit::Listing)
            .await
            .context("reading the account's organisations")?;
        let last = orgs.len() < PER_PAGE;
        let progress = all.add(orgs);
        if last {
            return Ok(all.all.into_iter().map(|o| o.login).collect());
        }
        if !progress {
            return Err(pages.unfinished("the provider gave the same page twice"));
        }
    }
    Err(pages.unfinished(&format!("it goes on after {MAX_PAGES} pages")))
}

/// Checks `token` with GitHub and stores it for `integration`; returns whom
/// it acts as. A token for another account than the configured `login` is
/// refused, so a browser signed in to the wrong account cannot slip one in.
pub async fn login(
    integration: &str,
    config: &GitHubConfig,
    token: &str,
) -> anyhow::Result<Account> {
    let given = Approved {
        token: token.to_string(),
        expires_at: None,
        refresh: None,
    };
    keep_token(integration, config, given, || Ok(())).await
}

/// The refresh token of an OAuth app with expiring user tokens, and when it
/// expires.
pub(crate) struct Refresh {
    pub(crate) token: String,
    pub(crate) expires_at: Option<jiff::Timestamp>,
}

/// Checks `token` and stores it as [`login`] does, under the renewal lock so
/// a concurrent renewal cannot overwrite a new sign-in.
async fn keep_token(
    integration: &str,
    config: &GitHubConfig,
    approved: Approved,
    first: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<Account> {
    let Approved {
        token,
        expires_at,
        refresh,
    } = approved;
    let token = token.trim();
    if token.is_empty() {
        bail!("no token given");
    }
    let mut account = match whoami(token).await? {
        Answer::Account(account) => account,
        Answer::Rejected => bail!("the token was rejected (401 from GitHub)"),
    };
    let expected = &config.username;
    if !expected.eq_ignore_ascii_case(&account.login) {
        bail!(
            "the token belongs to {}, but '{integration}' signs in as {expected}; sign in as {expected}, or change `username`",
            account.login
        );
    }
    check_agent_scopes(account.scopes.as_deref().unwrap_or_default())?;
    account.expires_at = expires_at.or(account.expires_at);
    if config.sign_in == GitHubSignIn::Oauth && config.expiring_tokens {
        let missing = match (account.expires_at.is_some(), refresh.is_some()) {
            (true, true) => None,
            (false, false) => Some("an expiry or a refresh token"),
            (false, true) => Some("an expiry"),
            (true, false) => Some("a refresh token"),
        };
        if let Some(missing) = missing {
            bail!(
                "GitHub returned a token without {missing} for '{integration}', even though `expiring_tokens = true`, so it was not stored; remove `expiring_tokens` to sign in without expiring tokens"
            );
        }
    }
    let (refresh_token, refresh_expires_at) = match refresh {
        Some(refresh) => (Some(refresh.token), refresh.expires_at),
        None => (None, None),
    };
    let _lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await?;
    first()?;
    store::set(
        &token_key(integration),
        &Stored {
            token: token.to_string(),
            login: account.login.clone(),
            scopes: account.scopes.clone(),
            expires_at: account.expires_at,
            refresh_token,
            refresh_expires_at,
            sign_in: config.sign_in,
            client_id: (config.sign_in == GitHubSignIn::Oauth)
                .then(|| client_id(config).map(str::to_string))
                .flatten(),
        },
    )?;
    crate::providers::ended::clear(integration);
    Ok(account)
}

pub fn logout(integration: &str) -> anyhow::Result<bool> {
    let pending = store::delete(&pending_key(integration))?;
    Ok(store::delete(&token_key(integration))? || pending)
}

/// Whether `stored` is still usable (a refreshable sign-in whose refresh
/// token has not expired, or a non-refreshable token that has not expired).
fn usable_stored(stored: &Stored) -> bool {
    let now = jiff::Timestamp::now();
    match &stored.refresh_token {
        Some(_) => stored.refresh_expires_at.is_none_or(|at| at > now),
        None => stored.expires_at.is_none_or(|at| at > now),
    }
}

pub fn is_signed_in(integration: &str) -> anyhow::Result<bool> {
    Ok(store::get::<Stored>(&token_key(integration))?.is_some_and(|s| usable_stored(&s)))
}

/// The sign-in stored for `integration` and the account its token belongs
/// to, from one read. A token for another account than `config` names
/// counts as no sign-in: fob refuses to use it.
pub(crate) fn sign_in_state(
    integration: &str,
    config: &GitHubConfig,
) -> anyhow::Result<(crate::providers::SignIn, Option<String>)> {
    use crate::providers::{SignIn, SignedOutReason};
    let now = jiff::Timestamp::now();
    let s = match store::read::<Stored>(&token_key(integration))? {
        store::Read::Absent => return Ok((SignIn::SignedOut(SignedOutReason::NotSignedIn), None)),
        store::Read::Unreadable => {
            return Ok((SignIn::SignedOut(SignedOutReason::OlderRelease), None));
        }
        store::Read::Present(s) => s,
    };
    if !same_account(&s, config) {
        return Ok((SignIn::SignedOut(SignedOutReason::NotSignedIn), None));
    }
    // An expired token or refresh token stays a session that ended, so its
    // standing says it expired rather than that nothing is stored.
    let ends = match s.refresh_token {
        Some(_) => s
            .refresh_expires_at
            .map(|at| (at, at > now))
            .or_else(|| s.expires_at.map(|at| (at, true))),
        None => s.expires_at.map(|at| (at, false)),
    };
    let sign_in = match ends {
        Some((expires_at, refreshable)) => SignIn::Session {
            expires_at,
            refreshable,
        },
        None => SignIn::Token,
    };
    Ok((sign_in, Some(s.login)))
}

/// Whether `stored` belongs to the account `config` names.
fn same_account(stored: &Stored, config: &GitHubConfig) -> bool {
    config.username.eq_ignore_ascii_case(&stored.login)
}

/// Whether the stored sign-in matches `config`: same account, same `sign_in`
/// method, same `client_id` and expiring-token requirement for OAuth, every
/// scope in `extra_scopes`, and still usable.
pub fn session_matches(integration: &str, config: &GitHubConfig) -> anyhow::Result<bool> {
    let Some(stored) = store::get::<Stored>(&token_key(integration))? else {
        return Ok(false);
    };
    if !usable_stored(&stored) || !same_account(&stored, config) || stored.sign_in != config.sign_in
    {
        return Ok(false);
    }
    if config.sign_in == GitHubSignIn::Oauth {
        if stored.client_id.as_deref() != client_id(config) {
            return Ok(false);
        }
        if config.expiring_tokens && (stored.expires_at.is_none() || stored.refresh_token.is_none())
        {
            return Ok(false);
        }
    }
    // A scope added to `extra_scopes` since the sign-in needs a new one.
    if let Some(granted) = &stored.scopes
        && !config
            .extra_scopes
            .iter()
            .all(|wanted| scope_granted(granted, wanted))
    {
        return Ok(false);
    }
    Ok(true)
}

/// The stored token and its login, refused when the config now names
/// another account than the token's.
pub(super) fn stored(integration: &str, config: &GitHubConfig) -> Result<Stored> {
    let Some(stored) = store::get::<Stored>(&token_key(integration))? else {
        return Err(crate::providers::ended::not_signed_in(integration));
    };
    if !same_account(&stored, config) {
        return Err(Error::needs_login(
            integration,
            format!(
                "the token stored for '{integration}' belongs to {}, but its config now names {}",
                stored.login, config.username
            ),
        ));
    }
    Ok(stored)
}

/// The profile id of the account `login` in `integration`.
pub fn profile_id(integration: &str, login: &str) -> String {
    Profile::new(integration, login, LEAF, Target::Token {}).id
}

/// One profile per integration, `<integration>/<login>/github`. The
/// organisations are listed while signed in (renewing an expired token
/// first); a listing failure leaves them out rather than failing sync,
/// while keychain/vault errors propagate.
pub async fn discover(integration: &str, config: &GitHubConfig) -> Result<Vec<Profile>> {
    let login = config.username.clone();
    let orgs = match fresh(integration, config).await {
        Ok(stored) => match orgs(&stored.token).await {
            Ok(orgs) => orgs,
            Err(e) => {
                tracing::warn!("could not list the organisations of {login}: {e:#}");
                Vec::new()
            }
        },
        Err(Error::NeedsLogin { .. }) => Vec::new(),
        Err(e) => return Err(e),
    };
    let account = login.clone();
    Ok(vec![Profile::new(
        integration,
        &account,
        LEAF,
        Target::GitHub { login, orgs },
    )])
}

async fn for_tool(integration: &str, config: &GitHubConfig) -> Result<Stored> {
    let stored = fresh(integration, config).await?;
    if let Some(scopes) = &stored.scopes {
        check_agent_scopes(scopes)?;
    } else if crate::Context::current().agent().is_some()
        && !(config.token_kind() == GitHubTokenKind::FineGrained
            && token_kind(&stored.token) == "fine-grained token")
    {
        return Err(anyhow::Error::from(crate::Coded::new(crate::Code::NotOpenToAgents,
            format!("GitHub did not report scopes for '{integration}'. Ask the user to check the token and sign in again")).with("integration", integration)).into());
    }
    Ok(stored)
}

pub async fn credentials(integration: &str, config: &GitHubConfig) -> Result<Credentials> {
    let stored = for_tool(integration, config).await?;
    let env: BTreeMap<String, String> = TOKEN_VARS
        .iter()
        .map(|var| (var.to_string(), stored.token.clone()))
        .collect();
    Ok(Credentials {
        env,
        expires_at: stored.expires_at,
        ..Default::default()
    })
}

/// Whether a refreshable stored token has five minutes or less left.
fn due(stored: &Stored) -> bool {
    stored.refresh_token.is_some()
        && stored.expires_at.is_some_and(|at| {
            at <= jiff::Timestamp::now()
                .saturating_add(jiff::SignedDuration::from_mins(5))
                .unwrap_or(at)
        })
}

/// The stored token, renewed first when it has a refresh token and is due,
/// and refused with `NeedsLogin` when a non-refreshable token has expired.
async fn fresh(integration: &str, config: &GitHubConfig) -> Result<Stored> {
    let stored = stored(integration, config)?;
    if stored.refresh_token.is_none()
        && stored
            .expires_at
            .is_some_and(|at| at <= jiff::Timestamp::now())
    {
        return Err(Error::needs_login(
            integration,
            format!("the GitHub token stored for '{integration}' has expired"),
        ));
    }
    if !due(&stored) {
        return Ok(stored);
    }
    renew(integration, config).await
}

enum RefreshError {
    Refused(String),
    Other(anyhow::Error),
}

fn from_now(seconds: Option<i64>) -> Option<jiff::Timestamp> {
    jiff::Timestamp::now()
        .saturating_add(jiff::SignedDuration::from_secs(seconds?))
        .ok()
}

/// Renews an expiring OAuth-app device-flow token with its refresh token
/// (no client secret, as GitHub documents for device-flow tokens), under a
/// lock so two processes do not spend the same refresh token.
///
/// The rotated token and refresh token are stored immediately without an
/// extra `GET /user` call. On transient failures, a still-valid access token
/// is returned; on permanent refusals, the dead stored token is forgotten and
/// `NeedsLogin` is returned.
async fn renew(integration: &str, config: &GitHubConfig) -> Result<Stored> {
    #[derive(Deserialize)]
    struct RefreshResponse {
        scope: Option<String>,
        #[serde(default)]
        access_token: Option<String>,
        #[serde(default)]
        expires_in: Option<i64>,
        #[serde(default)]
        refresh_token: Option<String>,
        #[serde(default)]
        refresh_token_expires_in: Option<i64>,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        error_description: Option<String>,
    }

    let lock = sign_in::lock(integration, sign_in::FOR_A_RENEWAL).await;
    let current = stored(integration, config)?;
    if !due(&current) {
        return Ok(current);
    }
    let _lock = match lock {
        Ok(lock) => lock,
        Err(e)
            if current
                .expires_at
                .is_some_and(|at| at > jiff::Timestamp::now()) =>
        {
            tracing::debug!("using the GitHub token as it is: {e:#}");
            return Ok(current);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(client_id) = current.client_id.as_deref() else {
        return Err(Error::needs_login(
            integration,
            format!("'{integration}' has no client_id to renew its sign-in through"),
        ));
    };
    let refresh = current.refresh_token.clone().unwrap_or_default();
    let renewed: std::result::Result<_, RefreshError> = async {
        let response = crate::http::client()
            .post(format!("{}/login/oauth/access_token", web_base()))
            .header("Accept", "application/json")
            .form(&[
                ("client_id", client_id),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                RefreshError::Other(anyhow::anyhow!(
                    "could not reach GitHub: {}",
                    e.without_url()
                ))
            })?
            .error_for_status()
            .map_err(|e| {
                RefreshError::Other(anyhow::anyhow!(
                    "GitHub refused the token request: {}",
                    e.without_url()
                ))
            })?;
        let tokens: RefreshResponse =
            crate::http::json(response, Limit::Small)
                .await
                .map_err(|e| {
                    RefreshError::Other(e.context("reading GitHub's answer to the token request"))
                })?;
        if let Some(error) = &tokens.error {
            let detail = match &tokens.error_description {
                Some(d) => format!("{d} ({error})"),
                None => error.clone(),
            };
            return Err(RefreshError::Refused(format!(
                "GitHub refused the token request: {detail}"
            )));
        }
        let token = tokens
            .access_token
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                RefreshError::Other(anyhow::anyhow!("GitHub answered without a token"))
            })?;
        let next_refresh = tokens
            .refresh_token
            .filter(|t| !t.is_empty())
            .map(|token| Refresh {
                token,
                expires_at: from_now(tokens.refresh_token_expires_in),
            });
        let scopes = tokens.scope.map(|s| {
            s.split([',', ' '])
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        });
        Ok((token, from_now(tokens.expires_in), next_refresh, scopes))
    }
    .await;
    match renewed {
        Ok((token, expires_at, next_refresh, scopes)) => {
            let (refresh_token, refresh_expires_at) = match next_refresh {
                Some(r) => (Some(r.token), r.expires_at),
                None => (current.refresh_token, current.refresh_expires_at),
            };
            let updated = Stored {
                token,
                login: current.login,
                scopes: scopes.or(current.scopes),
                expires_at: expires_at.or(current.expires_at),
                refresh_token,
                refresh_expires_at,
                sign_in: current.sign_in,
                client_id: current.client_id,
            };
            store::set(&token_key(integration), &updated)?;
            Ok(updated)
        }
        Err(RefreshError::Refused(message)) => {
            let reason =
                format!("GitHub would not renew the sign-in of '{integration}': {message}");
            if store::delete(&token_key(integration)).unwrap_or(false) {
                crate::providers::ended::record(integration, &reason);
            }
            Err(Error::needs_login(integration, reason))
        }
        Err(RefreshError::Other(e)) => {
            if current
                .expires_at
                .is_some_and(|at| at > jiff::Timestamp::now())
            {
                tracing::debug!(
                    "renewing the GitHub token for '{integration}' failed ({e:#}); using the token that is still valid"
                );
                return Ok(current);
            }
            Err(Error::Other(e.context(format!(
                "could not renew the GitHub sign-in for '{integration}'; try again, or run `fob login {integration}` if it persists"
            ))))
        }
    }
}

/// Checks the stored token with GitHub; says whom it acts as.
pub async fn check(integration: &str, config: &GitHubConfig) -> Result<String> {
    let stored = fresh(integration, config).await?;
    match whoami(&stored.token).await? {
        Answer::Rejected => Err(Error::needs_login(
            integration,
            "GitHub rejected the stored token (revoked, or expired)",
        )),
        Answer::Account(account) if !account.login.eq_ignore_ascii_case(&stored.login) => {
            Err(Error::needs_login(
                integration,
                format!(
                    "the stored token now acts as {}, not {} as when it was stored",
                    account.login, stored.login
                ),
            ))
        }
        Answer::Account(account) => Ok(format!("signed in as {}", account.describe())),
    }
}

/// Whether git's credentials for `host` are a github.com account's,
/// allowing an explicit default HTTPS port (`github.com:443`).
pub fn serves_git_host(host: &str) -> bool {
    let host = host.strip_suffix(":443").unwrap_or(host);
    GIT_HOSTS.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// Which account answers git.
#[derive(Debug, PartialEq, Eq)]
pub enum GitChoice {
    /// No GitHub integration is for this; another helper may answer.
    NotOurs,
    /// The integration and login to answer with.
    Use { integration: String, login: String },
    /// omnifob holds GitHub accounts but cannot pick one, or the one picked
    /// is signed out; git must not fall through to another helper.
    Refuse(String),
}

/// Picks the account for a git request: the one whose login is `username`
/// (git sends what `credential.https://github.com.username` says, which
/// `includeIf` sets per directory), else the only signed-in account. A
/// A GitHub integration whose stored sign-in could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableSignIn {
    pub integration: String,
    pub error: String,
}

/// Formats a per-integration unreadable sign-in error with its cause and fix.
fn unreadable_error(integration: &str, err: &str) -> String {
    format!(
        "could not read the sign-in of '{integration}': {err}; unlock the keychain or run `fob login {integration}`"
    )
}

/// Like [`choose_for_git`], also returning any integrations skipped because
/// their stored sign-in could not be read so callers can warn once.
pub fn choose_for_git_with_warnings(
    config: &Config,
    username: Option<&str>,
) -> anyhow::Result<(GitChoice, Vec<UnreadableSignIn>)> {
    let github_integrations: Vec<(&str, &str)> = config
        .integrations
        .iter()
        .filter_map(|(name, integration)| match integration {
            Integration::GitHub(c) => Some((name.as_str(), c.username.as_str())),
            _ => None,
        })
        .collect();
    if github_integrations.is_empty() {
        return Ok((GitChoice::NotOurs, Vec::new()));
    }
    let names = |cs: &[(&str, &str)]| {
        cs.iter()
            .map(|(name, _)| format!("'{name}'"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match username {
        Some(username) => {
            let matching: Vec<(&str, &str)> = github_integrations
                .into_iter()
                .filter(|(_, login)| login.eq_ignore_ascii_case(username))
                .collect();
            let choice = match matching.as_slice() {
                [] => GitChoice::NotOurs,
                [(integration, login)] => match is_signed_in(integration) {
                    Ok(true) => GitChoice::Use {
                        integration: (*integration).to_string(),
                        login: (*login).to_string(),
                    },
                    Ok(false) => GitChoice::Refuse(format!(
                        "'{integration}' signs in as {username} but is signed out; run `fob login {integration}`"
                    )),
                    Err(e) => bail!("{}", unreadable_error(integration, &format!("{e:#}"))),
                },
                several => GitChoice::Refuse(format!(
                    "several integrations sign in as {username}: {}; keep one",
                    names(several)
                )),
            };
            Ok((choice, Vec::new()))
        }
        None => {
            let mut signed_in = Vec::new();
            let mut unreadable = Vec::new();
            for (integration, login) in github_integrations {
                match is_signed_in(integration) {
                    Ok(true) => signed_in.push((integration, login)),
                    Ok(false) => {}
                    Err(e) => unreadable.push(UnreadableSignIn {
                        integration: integration.to_string(),
                        error: format!("{e:#}"),
                    }),
                }
            }
            let choice = match signed_in.as_slice() {
                [] if !unreadable.is_empty() => {
                    let details: Vec<String> = unreadable
                        .iter()
                        .map(|u| unreadable_error(&u.integration, &u.error))
                        .collect();
                    bail!("{}", details.join("; "));
                }
                [] => GitChoice::NotOurs,
                [(integration, login)] => GitChoice::Use {
                    integration: (*integration).to_string(),
                    login: (*login).to_string(),
                },
                several => GitChoice::Refuse(format!(
                    "several GitHub accounts are signed in ({}) and git named none; set `credential.https://github.com.username` for this repository, as an `includeIf` section of your git config can per directory",
                    names(several)
                )),
            };
            Ok((choice, unreadable))
        }
    }
}

/// Chooses the `github` integration for a git credential request. A named
/// username no integration signs in as is left to other helpers without
/// touching the keychain or vault.
pub fn choose_for_git(config: &Config, username: Option<&str>) -> anyhow::Result<GitChoice> {
    let (choice, unreadable) = choose_for_git_with_warnings(config, username)?;
    for skipped in unreadable {
        tracing::warn!(
            "skipping '{}': could not read its sign-in ({}); unlock the keychain or run `fob login {}`",
            skipped.integration,
            skipped.error,
            skipped.integration
        );
    }
    Ok(choice)
}

/// The token and optional expiry of `integration`, for answering git.
pub async fn git_credential(
    integration: &str,
    config: &GitHubConfig,
) -> Result<(String, Option<jiff::Timestamp>)> {
    let stored = for_tool(integration, config).await?;
    Ok((stored.token, stored.expires_at))
}

/// The token of `integration`, for answering git.
pub async fn git_token(integration: &str, config: &GitHubConfig) -> Result<String> {
    Ok(git_credential(integration, config).await?.0)
}

/// Check a public key against the account's signing keys without using a
/// credential. Compare the SSH wire blob, ignoring comments and titles.
pub async fn signing_key_registered(username: &str, blob: &[u8]) -> anyhow::Result<bool> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    crate::config::check_login(username).map_err(anyhow::Error::msg)?;
    #[derive(Deserialize)]
    struct Key {
        key: String,
    }
    let mut previous = None;
    for page in 1..=MAX_PAGES {
        let response = crate::http::client()
            .get(format!(
                "{}/users/{username}/ssh_signing_keys?per_page=100&page={page}",
                api_base()
            ))
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .context("could not reach GitHub")?;
        if !response.status().is_success() {
            bail!("GitHub signing key lookup returned {}", response.status());
        }
        let keys: Vec<Key> = crate::http::json(response, Limit::Listing).await?;
        for key in &keys {
            let encoded = key
                .key
                .split_ascii_whitespace()
                .nth(1)
                .context("invalid signing key from GitHub")?;
            if !blob.is_empty()
                && STANDARD
                    .decode(encoded)
                    .context("invalid signing key encoding from GitHub")?
                    == blob
            {
                return Ok(true);
            }
        }
        if keys.len() < 100 {
            return Ok(false);
        }
        let first = keys.into_iter().next().map(|k| k.key);
        if previous == first {
            bail!("GitHub repeated a page of signing keys");
        }
        previous = first;
    }
    bail!("GitHub signing key listing exceeded {MAX_PAGES} pages")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_describe_their_scopes() {
        let account = |scopes: Option<&[&str]>| Account {
            login: "octocat".to_string(),
            scopes: scopes.map(|s| s.iter().map(|s| s.to_string()).collect()),
            expires_at: None,
            kind: "fine-grained token",
        };
        assert_eq!(
            account(Some(&["repo", "read:org"])).describe(),
            "octocat with scopes repo, read:org"
        );
        assert_eq!(account(Some(&[])).describe(), "octocat with no scopes");
        assert_eq!(account(None).describe(), "octocat (fine-grained token)");
        let expiring = Account {
            expires_at: Some("2026-12-31T08:00:00Z".parse().unwrap()),
            ..account(None)
        };
        assert_eq!(
            expiring.describe(),
            "octocat (fine-grained token), until 2026-12-31 08:00 UTC"
        );
    }

    #[test]
    fn token_expiry_is_read_in_githubs_formats() {
        let at: jiff::Timestamp = "2026-12-31T08:00:00Z".parse().unwrap();
        assert_eq!(parse_expiration("2026-12-31 08:00:00 UTC"), Some(at));
        assert_eq!(parse_expiration("2026-12-31 09:00:00 +0100"), Some(at));
        assert_eq!(parse_expiration("soon"), None);
    }

    #[test]
    fn the_oauth_app_suggestions_name_the_program_and_link_only_the_account() {
        let fields = oauth_app_fields("jdoe-client");
        assert_eq!(fields[0], ("Application name", "omnifob".into()));
        // The homepage is the account's own: one shared link would tie
        // every user's accounts together and point them at omnifob.
        assert_eq!(
            fields[1],
            ("Homepage URL", "https://github.com/jdoe-client".into())
        );
        for (_, value) in &fields[1..] {
            assert!(!value.contains("omnifob"), "{value}");
        }
    }

    #[test]
    fn the_oauth_app_page_comes_filled_in() {
        assert_eq!(
            new_oauth_app_url("jdoe-client"),
            "https://github.com/settings/applications/new?oauth_application%5Bname%5D=omnifob&oauth_application%5Burl%5D=https%3A%2F%2Fgithub.com%2Fjdoe-client&oauth_application%5Bcallback_url%5D=http%3A%2F%2F127.0.0.1%2F&oauth_application%5Bdevice_flow_enabled%5D=1"
        );
    }

    #[test]
    fn the_token_page_comes_filled_in() {
        let config = |text: &str| match Config::parse(&format!(
            "[integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\n{text}"
        ))
        .unwrap()
        .integration("client")
        .unwrap()
        {
            Integration::GitHub(c) => c.clone(),
            _ => unreachable!(),
        };
        let fine = "sign_in = \"token\"\ntoken = \"fine-grained\"\n";
        let url = new_token_url("client", &config(&format!("{fine}owner = \"acme\"")));
        assert!(
            url.starts_with(
                "https://github.com/settings/personal-access-tokens/new?name=omnifob%20client&"
            ),
            "{url}"
        );
        for part in [
            "&expires_in=30",
            "&target_name=acme",
            "&contents=write",
            "&pull_requests=write",
            "&metadata=read",
        ] {
            assert!(url.contains(part), "{part}: {url}");
        }
        assert!(!url.contains("workflows"), "{url}");
        assert!(!new_token_url("client", &config(fine)).contains("target_name"));
        let classic = "https://github.com/settings/tokens/new?scopes=repo,read:org,gist,workflow&description=omnifob%20client%20%28jdoe-client%29";
        assert_eq!(
            new_token_url("client", &config("sign_in = \"token\"")),
            classic
        );
        assert_eq!(new_token_url("client", &config("")), classic);
        assert_eq!(
            new_token_url(
                "client",
                &config("sign_in = \"token\"\nextra_scopes = [\"user\", \"gist\", \"project\"]")
            ),
            "https://github.com/settings/tokens/new?scopes=repo,read:org,gist,workflow,user,project&description=omnifob%20client%20%28jdoe-client%29"
        );
        let long = new_token_url(&"x".repeat(60), &config(fine));
        assert!(
            long.contains(&format!("name=omnifob%20{}&", "x".repeat(32))),
            "{long}"
        );
    }

    #[test]
    fn git_hosts_are_github_com_and_its_gists() {
        assert!(serves_git_host("github.com"));
        assert!(serves_git_host("GitHub.com"));
        assert!(serves_git_host("gist.github.com"));
        assert!(!serves_git_host("ghe.example.com"));
        assert!(!serves_git_host("github.com.evil.example"));
    }

    #[test]
    fn profile_ids_name_the_login() {
        assert_eq!(profile_id("work", "Octo-Cat"), "work/octo-cat/github");
    }

    #[test]
    fn verification_uri_must_be_github_web_url() {
        assert!(check_verification_uri("https://github.com/login/device").is_ok());
        for bad in [
            "http://github.com/login/device",
            "https://evil.example/login/device",
            "file:///etc/passwd",
            "ms-msdt:/id",
            "--gpu-launcher=calc",
        ] {
            assert!(check_verification_uri(bad).is_err(), "{bad:?}");
        }
    }
}
