//! Signing in through a private GitHub App of the user's own
//! (`sign_in = "app"`).
//!
//! GitHub's only user tokens that expire, and renew without a person, are a
//! GitHub App's: eight hours, renewed with a refresh token that lasts six
//! months and is replaced on every use. Rather than one app for everyone,
//! whose owner would stand between every user and GitHub, `fob login`
//! creates one per user from a manifest: a page fob serves on 127.0.0.1
//! posts it to GitHub, the user clicks Create, and GitHub sends a code back
//! that fob exchanges for the app's client ID and secret. The app is
//! private, so it can be installed only on the user's own account, and
//! reaches that account's repositories and nothing else.
//!
//! The sign-in is GitHub's web flow with PKCE, redirected to a fixed port
//! on 127.0.0.1 registered with the app when it was created. Exchanging the
//! code and renewing the token need the client secret, which stays in the
//! keychain: it belongs to the user's own app.

use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use super::{
    Account, FINE_GRAINED_PERMISSIONS, RENEW_LOCK_TIMEOUT, Refresh, Stored, api_base, keep_token,
    lock_name, request, stored, token_key, web_base,
};
use crate::config::{GitHubConfig, GitHubSignIn};
use crate::oauth::{Loopback, Pkce, percent_encode};
use crate::{Error, Result, store};

/// The keychain key of the app fob created for an integration.
pub fn app_key(integration: &str) -> String {
    format!("github/{integration}/app")
}

/// The app fob created. Not `Debug`: it holds the client secret.
#[derive(Serialize, Deserialize)]
struct App {
    id: u64,
    slug: String,
    client_id: String,
    client_secret: String,
    /// The port of the callback URL registered with the app.
    port: u16,
    /// The GitHub account that owns the private app.
    owner: String,
}

/// What the person does in the browser, in order; each comes with the URL
/// to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// Check the app's details and click Create GitHub App.
    Create(&'a str),
    /// Approve the sign-in through the app.
    Authorize(&'a str),
    /// Install the app on the account, choosing its repositories.
    Install(&'a str),
}

/// Whether fob created an app for `integration`.
pub fn has_app(integration: &str) -> anyhow::Result<bool> {
    Ok(store::get::<App>(&app_key(integration))?.is_some())
}

/// Removes the stored private GitHub App credentials for `integration`.
pub fn forget_app(integration: &str) -> anyhow::Result<bool> {
    store::delete(&app_key(integration))
}

/// Signs `integration` in through its app, creating the app first when
/// there is none (or when `username` changed to another account) and asking
/// for it to be installed when it is not yet. `open` is told each step and
/// its URL.
pub async fn login(
    integration: &str,
    config: &GitHubConfig,
    mut open: impl FnMut(Step<'_>),
) -> anyhow::Result<Account> {
    let app = match store::get::<App>(&app_key(integration))? {
        Some(app) if app.owner.eq_ignore_ascii_case(&config.username) => app,
        Some(_) => {
            store::delete(&app_key(integration))?;
            create(integration, config, &mut open).await?
        }
        None => create(integration, config, &mut open).await?,
    };
    let (account, token) = authorize(integration, config, &app, &mut open).await?;
    ensure_installed(&token, &app, &mut open).await?;
    Ok(account)
}

/// The app's name, which must be unique across GitHub and at most 34
/// characters: `fob-<login>-<6 random characters>`, the login shortened to
/// fit. The random part keeps a name someone else took first from blocking
/// the creation.
fn app_name(login: &str) -> anyhow::Result<String> {
    let suffix: String = crate::oauth::random_string(12)?
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .take(6)
        .collect();
    let room = 34 - "fob--".len() - suffix.len();
    let login: String = login.to_ascii_lowercase().chars().take(room).collect();
    Ok(format!("fob-{}-{suffix}", login.trim_end_matches('-')))
}

/// The manifest of the app fob creates for account `login`: private, no
/// webhook, and the repository permissions a fine-grained token gets. Its
/// homepage is the account's own profile, so nothing in the app points
/// elsewhere.
fn manifest(name: &str, login: &str, port: u16) -> serde_json::Value {
    let permissions: serde_json::Map<String, serde_json::Value> = FINE_GRAINED_PERMISSIONS
        .iter()
        .map(|(permission, level)| (permission.to_string(), (*level).into()))
        .collect();
    serde_json::json!({
        "name": name,
        "url": format!("https://github.com/{login}"),
        "description": "Signs gh and git in, with tokens that last eight hours. Private to this account.",
        "redirect_url": format!("http://127.0.0.1:{port}/created"),
        "callback_urls": [format!("http://127.0.0.1:{port}/callback")],
        "public": false,
        "default_permissions": permissions,
        "default_events": [],
        "request_oauth_on_install": false,
    })
}

/// The page that sends the browser to GitHub with the manifest, which
/// GitHub takes only in a form post.
fn manifest_page(action: &str, manifest: &str) -> String {
    let action = crate::oauth::escape_html(action);
    let manifest = crate::oauth::escape_html(manifest);
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Create your GitHub App · fob</title>
<style>:root {{ color-scheme: light dark; }} body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 440px; margin: 15vh auto; padding: 0 16px; }}</style></head>
<body onload="document.forms[0].submit()">
<form method="post" action="{action}">
<input type="hidden" name="manifest" value="{manifest}">
<p>Sending you to GitHub to create the private app fob signs in through.</p>
<button type="submit">Continue to GitHub</button>
</form>
</body>
</html>
"#
    )
}

/// Creates the app from its manifest and keeps its credentials.
async fn create(
    integration: &str,
    config: &GitHubConfig,
    open: &mut impl FnMut(Step<'_>),
) -> anyhow::Result<App> {
    let loopback = Loopback::bind(0)?;
    let port = loopback.port();
    let state = crate::oauth::random_string(16)?;
    let start_path = format!("/start-{}", crate::oauth::random_string(16)?);
    let name = app_name(&config.username)?;
    let action = format!("{}/settings/apps/new?state={state}", web_base());
    let page = manifest_page(
        &action,
        &manifest(&name, &config.username, port).to_string(),
    );
    let loopback = loopback.serve_page(&start_path, page);
    open(Step::Create(&format!(
        "http://127.0.0.1:{port}{start_path}"
    )));
    let code = loopback.code("/created", &state, "GitHub").await?;

    #[derive(Deserialize)]
    struct Created {
        id: u64,
        slug: String,
        client_id: String,
        client_secret: String,
        owner: Owner,
    }
    #[derive(Deserialize)]
    struct Owner {
        login: String,
    }
    let url = format!(
        "{}/app-manifests/{}/conversions",
        api_base(),
        percent_encode(&code)
    );
    let response = crate::http::client()
        .post(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach GitHub: {}", e.without_url()))?;
    let status = response.status();
    if !status.is_success() {
        bail!("GitHub answered {status} when fob asked for the new app's credentials");
    }
    let created: Created = response
        .json()
        .await
        .context("reading the new app's credentials")?;
    let expected = &config.username;
    if !expected.eq_ignore_ascii_case(&created.owner.login) {
        bail!(
            "the app was created on {}'s account, but '{integration}' signs in as {expected}; delete it in that account's settings (Developer settings > GitHub Apps), sign in to GitHub as {expected}, and run `fob login {integration}` again",
            created.owner.login
        );
    }
    let app = App {
        id: created.id,
        slug: created.slug,
        client_id: created.client_id,
        client_secret: created.client_secret,
        port,
        owner: created.owner.login,
    };
    store::set(&app_key(integration), &app)?;
    Ok(app)
}

/// What GitHub's token endpoint answered.
#[derive(Deserialize)]
struct Tokens {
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

/// `seconds` from now.
fn from_now(seconds: Option<i64>) -> Option<jiff::Timestamp> {
    jiff::Timestamp::now()
        .saturating_add(jiff::SignedDuration::from_secs(seconds?))
        .ok()
}

enum ExchangeError {
    /// GitHub refused the client or refresh token itself: retrying will never
    /// succeed, so the sign-in (and, on `client_refused`, the app) must be
    /// forgotten.
    Refused {
        client_refused: bool,
        message: String,
    },
    /// Transient network, HTTP 5xx, or unexpected response.
    Other(anyhow::Error),
}

impl From<ExchangeError> for anyhow::Error {
    fn from(e: ExchangeError) -> Self {
        match e {
            ExchangeError::Refused { message, .. } => anyhow::anyhow!("{message}"),
            ExchangeError::Other(e) => e,
        }
    }
}

/// The client a token request goes through: the GitHub App fob created,
/// with its secret, or the account's OAuth app, whose device-flow tokens
/// renew with the client ID alone.
enum Client<'a> {
    App(&'a App),
    OAuth(&'a str),
}

/// Asks GitHub's token endpoint for tokens through `client` with `params`;
/// returns the token, its expiry and the refresh token.
async fn exchange(
    integration: &str,
    client: Client<'_>,
    params: &[(&str, &str)],
) -> std::result::Result<(String, Option<jiff::Timestamp>, Option<Refresh>), ExchangeError> {
    let mut form = match client {
        Client::App(app) => vec![
            ("client_id", app.client_id.as_str()),
            ("client_secret", app.client_secret.as_str()),
        ],
        Client::OAuth(client_id) => vec![("client_id", client_id)],
    };
    form.extend_from_slice(params);
    let tokens: Tokens = crate::http::client()
        .post(format!("{}/login/oauth/access_token", web_base()))
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            ExchangeError::Other(anyhow::anyhow!(
                "could not reach GitHub: {}",
                e.without_url()
            ))
        })?
        .error_for_status()
        .map_err(|e| {
            ExchangeError::Other(anyhow::anyhow!(
                "GitHub refused the token request: {}",
                e.without_url()
            ))
        })?
        .json()
        .await
        .map_err(|e| {
            ExchangeError::Other(
                anyhow::Error::from(e).context("reading GitHub's answer to the token request"),
            )
        })?;
    if let Some(error) = &tokens.error {
        let detail = match &tokens.error_description {
            Some(d) => format!("{d} ({error})"),
            None => error.clone(),
        };
        if error == "incorrect_client_credentials" && matches!(client, Client::App(_)) {
            let _ = store::delete(&app_key(integration));
            return Err(ExchangeError::Refused {
                client_refused: true,
                message: format!(
                    "GitHub no longer accepts the credentials of the app fob created for '{integration}' (deleted, or its secret reset); run `fob login {integration}` to create a new one"
                ),
            });
        }
        return Err(ExchangeError::Refused {
            client_refused: false,
            message: format!("GitHub refused the token request: {detail}"),
        });
    }
    let token = tokens
        .access_token
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ExchangeError::Other(anyhow::anyhow!("GitHub answered without a token")))?;
    let refresh = tokens
        .refresh_token
        .filter(|t| !t.is_empty())
        .map(|token| Refresh {
            token,
            expires_at: from_now(tokens.refresh_token_expires_in),
        });
    Ok((token, from_now(tokens.expires_in), refresh))
}

/// GitHub's web flow with PKCE through the app; keeps the tokens and returns
/// the verified account along with the fresh token for [`ensure_installed`].
async fn authorize(
    integration: &str,
    config: &GitHubConfig,
    app: &App,
    open: &mut impl FnMut(Step<'_>),
) -> anyhow::Result<(Account, String)> {
    let pkce = Pkce::new()?;
    let loopback = Loopback::bind(app.port).with_context(|| {
        format!(
            "the app's callback is on port {}, registered when fob created it",
            app.port
        )
    })?;
    let redirect = format!("http://127.0.0.1:{}/callback", app.port);
    let mut url = format!(
        "{}/login/oauth/authorize?client_id={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
        web_base(),
        percent_encode(&app.client_id),
        percent_encode(&redirect),
        percent_encode(&pkce.state),
        percent_encode(&pkce.challenge)
    );
    // GitHub's sign-in page suggests this account.
    url.push_str(&format!("&login={}", percent_encode(&config.username)));
    open(Step::Authorize(&url));
    let code = loopback.code("/callback", &pkce.state, "GitHub").await?;
    let (token, expires_at, refresh) = exchange(
        integration,
        Client::App(app),
        &[
            ("code", code.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", pkce.verifier.as_str()),
        ],
    )
    .await?;
    let account = keep_token(integration, config, &token, expires_at, refresh).await?;
    Ok((account, token))
}

/// How often fob looks whether the app has been installed, and for how
/// long.
const INSTALL_POLL: Duration = Duration::from_secs(3);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

/// Opens the app's installation page unless the app is installed where the
/// signed-in account can see it, then waits until it is. Uses `token` in
/// memory instead of re-reading the keychain on every poll, and retries
/// transient failures until the timeout.
async fn ensure_installed(
    token: &str,
    app: &App,
    open: &mut impl FnMut(Step<'_>),
) -> anyhow::Result<()> {
    if is_installed(token, app.id).await? {
        return Ok(());
    }
    open(Step::Install(&format!(
        "{}/apps/{}/installations/new",
        web_base(),
        percent_encode(&app.slug)
    )));
    let deadline = std::time::Instant::now() + INSTALL_TIMEOUT;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(INSTALL_POLL).await;
        match is_installed(token, app.id).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => tracing::debug!("checking app installation failed, retrying: {e:#}"),
        }
    }
    bail!(
        "the app was not installed within 10 minutes; install it from {}/apps/{}, and gh and git reach the repositories you choose",
        web_base(),
        percent_encode(&app.slug)
    )
}

/// Whether the app `app_id` is installed where the token's account sees it
/// (`GET /user/installations`).
async fn is_installed(token: &str, app_id: u64) -> anyhow::Result<bool> {
    #[derive(Deserialize)]
    struct Installations {
        installations: Vec<Installation>,
    }
    #[derive(Deserialize)]
    struct Installation {
        app_id: u64,
    }
    let url = format!("{}/user/installations?per_page=100", api_base());
    let response = request(&url, token)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach GitHub: {}", e.without_url()))?;
    let status = response.status();
    if !status.is_success() {
        bail!("GitHub answered {status} when fob looked for the app's installation");
    }
    let found: Installations = response
        .json()
        .await
        .context("reading the app's installations")?;
    Ok(found.installations.iter().any(|i| i.app_id == app_id))
}

/// Renews the token of a GitHub App or OAuth app sign-in with its refresh
/// token (an OAuth app's device-flow token without the client secret, as
/// GitHub documents), under a lock so two processes do not spend the same
/// refresh token; another one that renewed meanwhile wins.
///
/// The rotated token and refresh token are stored immediately without an
/// extra `GET /user` call, so a transient error after rotation cannot discard
/// the spent refresh token's replacement. On transient failures, a still-valid
/// access token is returned; on permanent refusals, the dead stored token is
/// forgotten and `NeedsLogin` is returned.
pub(super) async fn renew(integration: &str, config: &GitHubConfig) -> Result<Stored> {
    let _lock = store::lock(&lock_name(integration), RENEW_LOCK_TIMEOUT).await?;
    let current = stored(integration, config)?;
    if !super::due(&current) {
        return Ok(current);
    }
    let app = match current.sign_in {
        GitHubSignIn::App => match store::get::<App>(&app_key(integration))? {
            Some(app) => Some(app),
            None => {
                return Err(Error::needs_login(
                    integration,
                    format!("the app fob created for '{integration}' is gone"),
                ));
            }
        },
        GitHubSignIn::Oauth | GitHubSignIn::Token => None,
    };
    // The app that issued the refresh token, which only it accepts.
    let client = match (current.sign_in, &app, current.client_id.as_deref()) {
        (GitHubSignIn::App, Some(app), _) => Client::App(app),
        (GitHubSignIn::Oauth, _, Some(id)) => Client::OAuth(id),
        _ => {
            return Err(Error::needs_login(
                integration,
                format!("'{integration}' has no client_id to renew its sign-in through"),
            ));
        }
    };
    let refresh = current.refresh_token.clone().unwrap_or_default();
    let renewed = exchange(
        integration,
        client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ],
    )
    .await;
    match renewed {
        Ok((token, expires_at, next_refresh)) => {
            let (refresh_token, refresh_expires_at) = match next_refresh {
                Some(r) => (Some(r.token), r.expires_at),
                None => (current.refresh_token, current.refresh_expires_at),
            };
            let updated = Stored {
                token,
                login: current.login,
                scopes: current.scopes,
                expires_at: expires_at.or(current.expires_at),
                refresh_token,
                refresh_expires_at,
                sign_in: current.sign_in,
                client_id: current.client_id,
            };
            store::set(&token_key(integration), &updated)?;
            Ok(updated)
        }
        Err(ExchangeError::Refused {
            client_refused,
            message,
        }) => {
            // Forget the dead sign-in so `fob status` does not claim it is
            // still valid for months.
            let _ = store::delete(&token_key(integration));
            let reason = if client_refused {
                message
            } else {
                format!("GitHub would not renew the sign-in: {message}")
            };
            Err(Error::needs_login(integration, reason))
        }
        Err(ExchangeError::Other(e)) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_are_named_after_their_account() {
        let named = app_name("Octo-Cat").unwrap();
        assert!(named.starts_with("fob-octo-cat-"), "{named}");
        assert_eq!(named.len(), "fob-octo-cat-".len() + 6, "{named}");
        assert_ne!(named, app_name("Octo-Cat").unwrap());
        let long = app_name(&"a".repeat(39)).unwrap();
        assert_eq!(long.len(), 34, "{long}");
    }

    #[test]
    fn the_manifest_asks_for_a_private_app_without_webhooks() {
        let m = manifest("fob-me-abc123", "me", 51234);
        assert_eq!(m["public"], false);
        assert_eq!(m["url"], "https://github.com/me");
        assert_eq!(m["redirect_url"], "http://127.0.0.1:51234/created");
        assert_eq!(m["callback_urls"][0], "http://127.0.0.1:51234/callback");
        assert_eq!(m["default_permissions"]["contents"], "write");
        assert_eq!(m["default_permissions"]["metadata"], "read");
        assert!(m["default_permissions"].get("workflows").is_none());
        assert!(m.get("hook_attributes").is_none());
        let page = manifest_page(
            "https://github.com/settings/apps/new?state=s",
            &m.to_string(),
        );
        assert!(
            page.contains(r#"action="https://github.com/settings/apps/new?state=s""#),
            "{page}"
        );
        assert!(page.contains("&quot;public&quot;:false"), "{page}");
    }
}
