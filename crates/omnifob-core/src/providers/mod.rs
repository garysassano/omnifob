//! Provider dispatch: each integration kind implements sign-in, discovery,
//! credentials and a console link.

pub mod aws;
pub mod azure;
pub mod cloudflare;
pub mod command;
mod device;
pub mod ended;
pub mod gcp;
pub mod github;
pub(crate) mod request;
pub(crate) mod sign_in;
pub mod token;

use anyhow::Context;
use jiff::Timestamp;

use self::aws::partition::Partition;
use crate::profile::{ProfileCache, SyncedProfiles};
use crate::{Config, Credentials, Error, Integration, Profile, Result, Target, store};

/// Result of evaluating an integration's rules offline against cached
/// discovery results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineDiscovery {
    pub profiles: Vec<Profile>,
    /// True when the integration needs a live `fob sync` to discover its base
    /// accounts, projects, or subscriptions and no cached entry exists yet.
    pub needs_sync: bool,
}

/// Evaluates `integration`'s rules offline against `cached` profiles, without
/// touching the network or keychain.
pub fn discover_offline(
    name: &str,
    integration: &Integration,
    cached: &[Profile],
) -> anyhow::Result<OfflineDiscovery> {
    let (profiles, needs_sync) = match integration {
        Integration::AwsSso(config) => aws::sso::discover_offline(name, config, cached)?,
        Integration::AwsIam(config) => aws::iam::discover_offline(name, config, cached)?,
        Integration::AwsLogin(config) => aws::login::discover_offline(name, config, cached)?,
        Integration::Cloudflare(config) => cloudflare::discover_offline(name, config, cached)?,
        Integration::Gcp(config) => gcp::discover_offline(name, config, cached)?,
        Integration::Azure(config) => azure::discover_offline(name, config, cached)?,
        Integration::Token(config) => (token::discover(name, config), false),
        Integration::Command(config) => (command::discover(name, config), false),
        Integration::GitHub(config) => {
            let orgs = cached
                .iter()
                .find_map(|p| match &p.target {
                    Target::GitHub { orgs, .. } => Some(orgs.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            let profile = Profile::new(
                name,
                &config.username,
                "github",
                Target::GitHub {
                    login: config.username.clone(),
                    orgs,
                },
            );
            (vec![profile], false)
        }
    };
    crate::profile::check_unique_ids(name, &profiles)?;
    Ok(OfflineDiscovery {
        profiles,
        needs_sync,
    })
}

/// The profiles of `integration` as the config has it now, from what was
/// synced: offline, and `None` when only a sync can tell, as it signs in
/// elsewhere than it did then.
pub fn active(
    name: &str,
    integration: &Integration,
    synced: &SyncedProfiles,
) -> anyhow::Result<Option<Vec<Profile>>> {
    if synced
        .source
        .as_ref()
        .is_some_and(|source| *source != integration.source())
    {
        return Ok(None);
    }
    let OfflineDiscovery {
        profiles,
        needs_sync,
    } = discover_offline(name, integration, &synced.profiles)?;
    // An integration may have had nothing to offer. One whose profiles all
    // go, though, has become something else if nobody noted what it was.
    let nothing_left = !synced.profiles.is_empty()
        && (needs_sync || (profiles.is_empty() && synced.source.is_none()));
    Ok((!nothing_left).then_some(profiles))
}

/// What was synced, as `config` has it now: without the integrations it
/// does not have, and those [`active`] cannot tell.
pub fn active_profiles(config: &Config, stored: &ProfileCache) -> ProfileCache {
    let mut view = ProfileCache::default();
    for (name, integration) in &config.integrations {
        let Some(synced) = stored.integrations.get(name) else {
            continue;
        };
        match active(name, integration, synced) {
            Ok(Some(profiles)) => {
                let mut synced = synced.clone();
                synced.profiles = profiles;
                view.integrations.insert(name.clone(), synced);
            }
            Ok(None) => {}
            Err(e) => tracing::debug!("'{name}' needs another sync: {e:#}"),
        }
    }
    view
}

/// Discovers every profile an integration offers. Those `synced` before
/// stand in, with a warning, for a part of them that cannot be asked for
/// now, such as one of several Azure tenants: left out, they would seem gone.
pub async fn discover(
    name: &str,
    integration: &Integration,
    synced: Option<&SyncedProfiles>,
) -> Result<Vec<Profile>> {
    let known = synced
        .filter(|synced| synced.source.as_ref() == Some(&integration.source()))
        .map_or(&[][..], |synced| &synced.profiles);
    let profiles = discover_unchecked(name, integration, known).await?;
    crate::profile::check_unique_ids(name, &profiles)?;
    Ok(profiles)
}

async fn discover_unchecked(
    name: &str,
    integration: &Integration,
    known: &[Profile],
) -> Result<Vec<Profile>> {
    match integration {
        Integration::AwsSso(config) => aws::sso::discover(name, config).await,
        Integration::AwsIam(config) => aws::iam::discover(name, config).await,
        Integration::AwsLogin(config) => aws::login::discover(name, config),
        Integration::Gcp(config) => gcp::discover(name, config).await,
        Integration::Azure(config) => azure::discover(name, config, known).await,
        Integration::Cloudflare(config) => {
            let profiles = cloudflare::discover(name, config).await?;
            // A good moment to delete expired tokens omnifob minted.
            let mut accounts: Vec<String> = profiles
                .iter()
                .filter_map(|p| match &p.target {
                    Target::Cloudflare { account_id, .. } => Some(account_id.clone()),
                    _ => None,
                })
                .collect();
            accounts.dedup();
            match cloudflare::cleanup(name, config, &accounts).await {
                Ok(_) | Err(Error::NeedsLogin { .. }) => {}
                Err(e) => tracing::warn!("could not clean up expired omnifob tokens: {e}"),
            }
            Ok(profiles)
        }
        Integration::Token(config) => Ok(token::discover(name, config)),
        Integration::Command(config) => Ok(command::discover(name, config)),
        Integration::GitHub(config) => github::discover(name, config).await,
    }
}

/// Deletes every token omnifob minted through a Cloudflare integration;
/// returns how many. Called before signing out. A token that cannot be
/// deleted does not stop the others and stays tracked; the first error is
/// returned once every token has been tried. `account_ids` are the accounts
/// known, for tokens minted before 0.29, which did not record theirs.
pub async fn revoke_all(
    name: &str,
    integration: &Integration,
    account_ids: &[String],
) -> Result<usize> {
    let Integration::Cloudflare(config) = integration else {
        return Ok(0);
    };
    cloudflare::revoke(name, config, None, account_ids).await
}

/// Removes the stored sign-in of an integration; returns whether one existed.
pub async fn logout(name: &str, integration: &Integration) -> anyhow::Result<bool> {
    // Not while a renewal is under way, which would store it again.
    let _lock = sign_in::lock(name, sign_in::FOR_A_PERSON).await?;
    // A sign-out the user asked for is just that: no ended session to tell of.
    ended::clear(name);
    crate::cache::replacing_sign_in(name, || match integration {
        Integration::AwsSso(_) => aws::sso::logout(name),
        Integration::AwsIam(_) => aws::iam::logout(name),
        Integration::AwsLogin(_) => aws::login::logout(name),
        Integration::Gcp(_) => gcp::logout(name),
        Integration::Azure(_) => azure::logout(name),
        Integration::Cloudflare(_) => cloudflare::logout(name),
        Integration::Token(_) => token::logout(name),
        Integration::GitHub(_) => github::logout(name),
        // Nothing is stored but cached credentials, which logout clears.
        Integration::Command(_) => Ok(false),
    })
}

/// Where `fob login --start` keeps a sign-in, for the integrations that have
/// the device flow.
fn device_key(name: &str, integration: &Integration) -> Option<String> {
    match integration {
        Integration::AwsSso(_) => Some(aws::sso::pending_key(name)),
        Integration::Azure(_) => Some(azure::pending_key(name)),
        Integration::GitHub(_) => Some(github::pending_key(name)),
        _ => None,
    }
}

/// Whether a device sign-in started in two steps waits for its approval. One
/// whose code expired does not.
pub fn has_started_sign_in(name: &str, integration: &Integration) -> anyhow::Result<bool> {
    match device_key(name, integration) {
        Some(key) => device::Slot::new(name, &key).is_waiting(),
        None => Ok(false),
    }
}

/// Forgets a device sign-in started in two steps, as when a sign-in that
/// still works is kept instead.
pub async fn forget_started_sign_in(name: &str, integration: &Integration) -> anyhow::Result<()> {
    match device_key(name, integration) {
        Some(key) => device::Slot::new(name, &key).forget().await,
        None => Ok(()),
    }
}

/// Removes a device sign-in started in two steps that is over or whose code
/// expired, and leaves one that still waits.
pub async fn tidy_started_sign_in(name: &str, integration: &Integration) -> anyhow::Result<()> {
    match device_key(name, integration) {
        Some(key) => device::Slot::new(name, &key).tidy().await,
        None => Ok(()),
    }
}

/// Why an integration has no usable sign-in stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedOutReason {
    /// No sign-in is stored: never signed in, or signed out with `fob
    /// logout`. Which one is not recorded.
    NotSignedIn,
    /// fob dropped a session the provider would no longer renew;
    /// [`ended::get`] says why and when.
    Ended,
    /// A sign-in is stored in a shape this release cannot read.
    OlderRelease,
}

/// Whether an integration has a usable sign-in stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignIn {
    SignedOut(SignedOutReason),
    /// A long-lived secret (such as a Cloudflare bootstrap token) is stored.
    Token,
    /// A session that expires; `refreshable` sessions renew without a browser.
    Session {
        expires_at: Timestamp,
        refreshable: bool,
    },
}

/// Whether a sign-in can be used, as far as what is stored tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    SignedIn,
    /// Its token expired, and it renews only while a session fob cannot see
    /// lasts: only the provider can tell.
    NeedsCheck,
    SignedOut,
}

impl SignIn {
    /// Whether the sign-in can be used at `now`, from what is stored alone.
    pub fn standing(self, now: Timestamp) -> Standing {
        match self {
            SignIn::SignedOut(_) => Standing::SignedOut,
            SignIn::Token => Standing::SignedIn,
            SignIn::Session { expires_at, .. } if expires_at > now => Standing::SignedIn,
            SignIn::Session {
                refreshable: true, ..
            } => Standing::NeedsCheck,
            SignIn::Session { .. } => Standing::SignedOut,
        }
    }
}

/// A sign-in as one read of the store found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub sign_in: SignIn,
    /// Who it signed in as, where that is known without asking the
    /// provider: the Google, Microsoft or GitHub account stored with it.
    pub account: Option<String>,
}

pub fn sign_in(name: &str, integration: &Integration) -> anyhow::Result<SignIn> {
    Ok(snapshot(name, integration)?.sign_in)
}

/// The sign-in and its account, read together so they cannot disagree.
pub fn snapshot(name: &str, integration: &Integration) -> anyhow::Result<Snapshot> {
    let (sign_in, account) = match integration {
        Integration::AwsSso(_) => (aws::sso::sign_in_state(name)?, None),
        Integration::AwsLogin(_) => (aws::login::sign_in_state(name)?, None),
        Integration::AwsIam(_) => (aws::iam::sign_in_state(name)?, None),
        Integration::Gcp(_) => gcp::sign_in_state(name)?,
        Integration::Azure(_) => azure::sign_in_state(name)?,
        // Nothing to sign in to: the program is run when needed.
        Integration::Command(_) => (SignIn::Token, None),
        Integration::Token(_) => (token::sign_in_state(name)?, None),
        Integration::GitHub(c) => github::sign_in_state(name, c)?,
        Integration::Cloudflare(c) if c.uses_oauth() => {
            (cloudflare::oauth::sign_in_state(name)?, None)
        }
        Integration::Cloudflare(_) => (cloudflare::bootstrap_sign_in_state(name)?, None),
    };
    let sign_in = match sign_in {
        SignIn::SignedOut(SignedOutReason::NotSignedIn) if ended::get(name).is_some() => {
            SignIn::SignedOut(SignedOutReason::Ended)
        }
        state => state,
    };
    Ok(Snapshot { sign_in, account })
}

/// Returns credentials for a profile, reusing cached ones while they are
/// fresh and were issued for the same request: the same role, command,
/// permissions, Region and so on as the config has now, with the same
/// sign-in. Fails for a profile the config no longer has.
///
/// `ttl` asks for a lifetime other than the configured one: minted
/// Cloudflare tokens, AWS sessions omnifob starts itself (chained and
/// cross-partition roles, IAM users and their roles) and Google service
/// account tokens honour it, and always get new credentials. These are not
/// cached, so the next call without `ttl` gets the configured lifetime again.
///
/// AWS credentials carry `AWS_ACCOUNT_ID`, which the SDKs use for
/// account-based endpoints.
///
/// Functions find their files, keychain and endpoints in the current
/// [`Context`](crate::Context); here, an in-memory keychain:
///
/// ```
/// use std::collections::BTreeMap;
///
/// use omnifob_core::store::Keychain;
/// use omnifob_core::{Config, Context, Integration, providers};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> anyhow::Result<()> {
/// let context = Context::builder().keychain(Keychain::Memory).build();
/// context.scope(async {
///     let config = Config::parse("[integrations.fly]\ntype = \"token\"\npreset = \"fly\"")?;
///     let Integration::Token(fly) = config.integration("fly")? else { unreachable!() };
///     // What `fob login fly` stores; Fly.io has no token check.
///     let secret = BTreeMap::from([("token".to_string(), "FlyV1 fm2_example".to_string())]);
///     providers::token::login("fly", fly, secret).await?;
///
///     let profile = providers::token::discover("fly", fly).remove(0);
///     assert_eq!(profile.id, "fly/default/fly");
///     let creds = providers::credentials(&config, &profile, true, None).await?;
///     assert_eq!(creds.env["FLY_API_TOKEN"], "FlyV1 fm2_example");
///     anyhow::Ok(())
/// })
/// .await
/// # }
/// ```
pub async fn credentials(
    config: &Config,
    profile: &Profile,
    use_cache: bool,
    ttl: Option<jiff::SignedDuration>,
) -> Result<Credentials> {
    let answer = credentials_with_source(config, profile, use_cache, ttl).await?;
    Ok(answer.credentials)
}

/// Credentials and whether they came from the cache.
#[derive(Debug)]
pub struct Answer {
    pub credentials: Credentials,
    pub cached: bool,
}

impl Answer {
    fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            cached: false,
        }
    }

    /// Whether a [`renew`] in the background now saves the next command from
    /// waiting: for cached credentials near their end, unless someone has to
    /// enter a code. Those that were just fetched are as good as a renewal's.
    pub fn renewal_is_due(&self, config: &Config, profile: &Profile) -> bool {
        self.cached
            && self.credentials.wants_renewal(Timestamp::now())
            && !asks_for_a_code(config, profile)
    }
}

/// Replaces a profile's cached credentials when that is due, for a
/// background process; returns whether it did. Nothing is fetched when
/// another command did it meanwhile, or when nothing that counts is cached
/// any more (the sign-in was replaced, or everything revoked).
pub async fn renew(config: &Config, profile: &Profile) -> Result<bool> {
    if matches!(profile.target, Target::Token {} | Target::GitHub { .. })
        || asks_for_a_code(config, profile)
    {
        return Ok(false);
    }
    let request = request::resolve(config.integration(&profile.integration)?, profile)?;
    let key = store::credentials_key(&profile.id);
    let _lock = fetching(profile).await?;
    let due = |creds: Credentials| creds.wants_renewal(Timestamp::now());
    if !request.kept(&key).is_some_and(due) {
        return Ok(false);
    }
    fetch_and_keep(config, profile, &request, &key, None, true).await?;
    Ok(true)
}

/// One fetch per profile at a time: parallel commands (credential_process
/// calls from one tool) then share the result, and ask for one MFA code.
/// After two minutes this one goes ahead: it fetches its own, and what
/// either caches is good. The sign-in has a lock of its own.
async fn fetching(profile: &Profile) -> anyhow::Result<Option<store::Lock>> {
    store::try_lock(
        &format!("credentials-{}", profile.id),
        std::time::Duration::from_secs(120),
    )
    .await
}

/// [`credentials`], saying whether they came from the cache, which decides
/// whether to [`renew`] them.
pub async fn credentials_with_source(
    config: &Config,
    profile: &Profile,
    use_cache: bool,
    ttl: Option<jiff::SignedDuration>,
) -> Result<Answer> {
    if let Some(ttl) = ttl {
        match profile.target {
            Target::Aws { .. } => return Err(anyhow::anyhow!(
                "--ttl does not apply to IAM Identity Center roles: the permission set sets the session length"
            )
            .into()),
            Target::Token {} => return Err(anyhow::anyhow!(
                "--ttl does not apply to stored tokens; they do not expire"
            )
            .into()),
            Target::GitHub { .. } => return Err(anyhow::anyhow!(
                "--ttl does not apply to GitHub tokens: GitHub sets their lifetime"
            )
            .into()),
            Target::Gcp { .. } | Target::Azure { .. } => return Err(anyhow::anyhow!(
                "--ttl does not apply to {}: the provider sets its tokens' lifetime",
                profile.id
            )
            .into()),
            Target::AwsLogin { .. } => return Err(anyhow::anyhow!(
                "--ttl does not apply to console sign-in credentials: AWS Sign-In always issues them for 15 minutes"
            )
            .into()),
            Target::Command { .. } if chosen_lifetime(config, profile).is_none() => {
                return Err(anyhow::anyhow!(
                    "--ttl does not apply to {}: set `ttl` on '{}' if its program takes a lifetime",
                    profile.id,
                    profile.integration
                )
                .into());
            }
            // The same bounds as the config's `ttl` keys.
            Target::Command { .. } if ttl < jiff::SignedDuration::from_mins(1) => {
                return Err(anyhow::anyhow!("--ttl must be at least 1m").into());
            }
            Target::Cloudflare { .. } if ttl <= crate::credentials::EXPIRY_MARGIN => {
                return Err(anyhow::anyhow!(
                    "--ttl must be longer than {:#} for Cloudflare tokens, which omnifob would otherwise mint again on every use",
                    crate::credentials::EXPIRY_MARGIN
                )
                .into());
            }
            _ => {}
        }
    }
    let use_cache = use_cache && ttl.is_none();

    // Static tokens are read straight from the keychain; caching adds nothing.
    if let (Integration::Token(c), Target::Token {}) =
        (config.integration(&profile.integration)?, &profile.target)
    {
        return token::credentials(&profile.integration, c).map(Answer::new);
    }
    if let (Integration::GitHub(c), Target::GitHub { .. }) =
        (config.integration(&profile.integration)?, &profile.target)
    {
        return github::credentials(&profile.integration, c)
            .await
            .map(Answer::new);
    }

    let request = request::resolve(config.integration(&profile.integration)?, profile)?;
    let key = store::credentials_key(&profile.id);
    let cached = || {
        let credentials = request.cached(&key).filter(|_| use_cache)?;
        Some(Answer {
            credentials,
            cached: true,
        })
    };
    if let Some(answer) = cached() {
        return Ok(answer);
    }

    let _lock = fetching(profile).await?;
    if let Some(answer) = cached() {
        return Ok(answer);
    }

    fetch_and_keep(config, profile, &request, &key, ttl, !use_cache)
        .await
        .map(Answer::new)
}

/// Gets new credentials and replaces the cached ones, unless `ttl` is given.
async fn fetch_and_keep(
    config: &Config,
    profile: &Profile,
    request: &crate::cache::Request,
    key: &str,
    ttl: Option<jiff::SignedDuration>,
    renew: bool,
) -> Result<Credentials> {
    let binding = match ttl {
        None => Some(request.bind().await),
        Some(_) => None,
    };
    let fresh = fetch(config, profile, ttl, renew).await?;
    // Console sign-in credentials and an IAM user's session may come from
    // the stored session, issued earlier; the others were issued now.
    let issued_at = match profile.target {
        Target::AwsLogin { .. } | Target::AwsIamSession { .. } => {
            fresh.issued_at.or(Some(Timestamp::now()))
        }
        _ => Some(Timestamp::now()),
    };
    let fresh = with_aws_account(profile, Credentials { issued_at, ..fresh });
    // The cache holds credentials of the configured lifetime only: a `ttl`
    // request must not leave its shorter (or longer) ones for the next call.
    // New credentials without `ttl`, as `fob console` gets, replace it.
    // A program's credentials without an expiry are fetched for each use:
    // omnifob cannot tell when they stop working.
    let cacheable = fresh.expires_at.is_some() || !matches!(profile.target, Target::Command { .. });
    if let Some(binding) = binding {
        let kept = if cacheable {
            binding
                .and_then(|b| crate::cache::keep(key, &b, &fresh))
                .inspect_err(|e| tracing::warn!("could not cache credentials: {e:#}"))
                .is_ok()
        } else {
            false
        };
        // What was cached before has been replaced all the same, and would
        // otherwise be handed out again by the next call.
        if !kept && let Err(e) = store::delete(key) {
            tracing::warn!(
                "could not delete the earlier credentials of {}, which the next command may get: {e:#}",
                profile.id
            );
        }
    }
    Ok(fresh)
}

/// Whether someone has to enter an MFA code each time new credentials are
/// requested: a chained or console sign-in's role with `mfa_serial`, and an
/// IAM user's session and `no_session` roles when the user has `mfa_serial`.
/// Not the user's other roles: they are assumed with its session, for which
/// the code was entered, so they are renewed while that lasts.
fn asks_for_a_code(config: &Config, profile: &Profile) -> bool {
    match (config.integration(&profile.integration), &profile.target) {
        (Ok(Integration::AwsSso(c)), Target::AwsChained { label, account_id }) => c
            .chained_role(label, account_id)
            .is_some_and(|role| role.mfa_serial.is_some()),
        (Ok(Integration::AwsIam(c)), Target::AwsIamRole { label, .. }) => {
            c.mfa_serial.is_some() && c.roles.get(label).is_some_and(|role| role.no_session)
        }
        (Ok(Integration::AwsIam(c)), Target::AwsIamSession { .. }) => c.mfa_serial.is_some(),
        (Ok(Integration::AwsLogin(c)), Target::AwsLoginRole { label, .. }) => c
            .roles
            .get(label)
            .is_some_and(|role| role.mfa_serial.is_some()),
        _ => false,
    }
}

/// The lifetime omnifob asks for when it gets a profile's credentials, for
/// the profiles whose lifetime it chooses and that take `ttl`: Cloudflare
/// tokens, chained, cross-partition, IAM users' and console sign-ins' roles,
/// and IAM user sessions, Google service accounts, and programs given a
/// `ttl`. `None` for the others, whose provider sets it, and for those that
/// ask for an MFA code: an agent's capped request is not cached, so it would
/// ask every time.
pub fn chosen_lifetime(config: &Config, profile: &Profile) -> Option<jiff::SignedDuration> {
    if asks_for_a_code(config, profile) {
        return None;
    }
    use jiff::SignedDuration;
    let hour = SignedDuration::from_hours(1);
    match (
        config.integration(&profile.integration).ok()?,
        &profile.target,
    ) {
        (Integration::Cloudflare(c), Target::Cloudflare { template, .. }) => Some(
            c.templates
                .get(template)
                .and_then(|t| t.ttl)
                .unwrap_or(c.ttl),
        ),
        (Integration::AwsSso(c), Target::AwsChained { label, account_id }) => {
            let role = c.chained_role(label, account_id)?;
            Some(role.duration.unwrap_or(hour))
        }
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, .. }) => {
            Some(c.cross_partition.get(label)?.duration_or_default())
        }
        (Integration::AwsIam(c), Target::AwsIamRole { label, .. }) => {
            let role = c.roles.get(label)?;
            Some(role.duration.unwrap_or(hour))
        }
        (Integration::AwsIam(c), Target::AwsIamSession { .. }) => {
            Some(c.session_duration.unwrap_or(SignedDuration::from_hours(8)))
        }
        (Integration::Gcp(c), Target::GcpServiceAccount { label, .. }) => {
            Some(c.service_accounts.get(label)?.lifetime.unwrap_or(hour))
        }
        (Integration::AwsLogin(c), Target::AwsLoginRole { label, .. }) => {
            let role = c.roles.get(label)?;
            Some(role.duration.unwrap_or(hour))
        }
        (Integration::Command(c), Target::Command { .. }) => c.ttl,
        _ => None,
    }
}

/// The Identity Center role a chained or cross-partition profile is
/// reached from, as `(account ID, permission set)`, so callers can name the
/// profile it starts from. `None` for other profiles, and for one whose
/// table or rule has left the config.
pub fn via_role(config: &Config, profile: &Profile) -> Option<(String, String)> {
    match (
        config.integration(&profile.integration).ok()?,
        &profile.target,
    ) {
        (Integration::AwsSso(c), Target::AwsChained { label, account_id }) => {
            let role = c.chained_role(label, account_id)?;
            Some((role.via_account_id.clone(), role.via_role.clone()))
        }
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, .. }) => {
            let role = c.cross_partition.get(label)?;
            Some((role.via_account_id.clone(), role.via_role.clone()))
        }
        _ => None,
    }
}

/// Lifetime cap and IAM scope-down policies applied to AWS credentials at
/// delivery time, shared by foreground commands and loopback SDK endpoint
/// renewals. Policies are applied in order (any `[agent]` policy first,
/// followed by an explicit `--scope-policy`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsDelivery {
    pub max_ttl: Option<jiff::SignedDuration>,
    pub policies: Vec<String>,
}

impl AwsDelivery {
    pub fn new(max_ttl: Option<jiff::SignedDuration>, policies: Vec<String>) -> Self {
        Self { max_ttl, policies }
    }

    pub fn is_empty(&self) -> bool {
        self.max_ttl.is_none() && self.policies.is_empty()
    }

    /// Applies this delivery restriction to `creds`, appending ` (agent)` to
    /// `label` when the active [`crate::Context`] enables provider-side agent
    /// marking.
    pub async fn apply(
        &self,
        config: &Config,
        profile: &Profile,
        creds: Credentials,
        label: &str,
    ) -> Result<Credentials> {
        if self.is_empty() {
            return Ok(creds);
        }
        let description = if crate::Context::current().mark_agent() {
            format!("{label} (agent)")
        } else {
            label.to_string()
        };
        let policies: Vec<&str> = self.policies.iter().map(String::as_str).collect();
        scope_aws_credentials(
            config,
            profile,
            creds,
            self.max_ttl,
            &policies,
            &description,
        )
        .await
    }
}

/// Scopes temporary AWS credentials with STS `GetScopedCredentials` —
/// shortening them to end within `max_ttl` and/or intersecting them with one
/// or more IAM scope-down `policies`. Multiple policies are applied in order
/// (each call adds a narrowing layer and never removes an earlier one). The
/// scoped copy is never cached.
///
/// When `policies` is empty, credentials that already end within `max_ttl`
/// (and non-AWS or `command` profiles) are returned unchanged. When a policy
/// is requested, non-AWS profiles and long-lived credentials without a session
/// token fail rather than silently returning unscoped credentials.
pub async fn scope_aws_credentials(
    config: &Config,
    profile: &Profile,
    mut creds: Credentials,
    max_ttl: Option<jiff::SignedDuration>,
    policies: &[&str],
    description: &str,
) -> Result<Credentials> {
    if !profile.target.is_aws() {
        if policies.is_empty() {
            return Ok(creds);
        }
        return Err(anyhow::anyhow!(
            "scope-down policies apply only to AWS profiles; {} is not one",
            profile.id
        )
        .into());
    }
    let shorten = max_ttl.filter(|max| {
        creds.expires_at.is_some_and(|at| {
            Timestamp::now()
                .saturating_add(*max)
                .is_ok_and(|limit| at > limit)
        })
    });
    if policies.is_empty() {
        let Some(max) = shorten else {
            return Ok(creds);
        };
        if matches!(profile.target, Target::Command { .. }) {
            return Ok(creds);
        }
        let region = aws_sts_region(config, profile, &creds)?;
        return Ok(
            aws::sts::scoped_credentials(&creds, &region, Some(max), None, description).await?,
        );
    }
    if !creds.env.contains_key("AWS_SESSION_TOKEN") {
        return Err(anyhow::anyhow!(
            "STS GetScopedCredentials requires temporary credentials (a session token); refusing \
             to hand out unscoped credentials for {}",
            profile.id
        )
        .into());
    }
    let region = aws_sts_region(config, profile, &creds)?;
    for (i, policy) in policies.iter().enumerate() {
        let duration = if i == 0 { shorten } else { None };
        creds = aws::sts::scoped_credentials(&creds, &region, duration, Some(policy), description)
            .await?;
    }
    Ok(creds)
}

fn aws_sts_region(config: &Config, profile: &Profile, creds: &Credentials) -> Result<String> {
    if let Some(region) = crate::provision::aws_region(creds) {
        return Ok(region.to_string());
    }
    let integration = config.integration(&profile.integration)?;
    Ok(
        aws_console_partition(&profile.integration, integration, &profile.target)?
            .default_region()
            .to_string(),
    )
}

/// The `ttl` to ask for so credentials last at most `max`: `max` when the
/// requested or chosen lifetime is longer, else the requested `ttl`. A
/// profile whose provider sets the lifetime keeps it.
pub fn capped_ttl(
    config: &Config,
    profile: &Profile,
    ttl: Option<jiff::SignedDuration>,
    max: jiff::SignedDuration,
) -> Option<jiff::SignedDuration> {
    match ttl.or_else(|| chosen_lifetime(config, profile)) {
        Some(lifetime) if lifetime > max && chosen_lifetime(config, profile).is_some() => Some(max),
        _ => ttl,
    }
}

/// Adds `AWS_ACCOUNT_ID` to an AWS profile's credentials before caching.
fn with_aws_account(profile: &Profile, mut creds: Credentials) -> Credentials {
    if profile.target.is_aws()
        && let Some(account) = profile.target.account_id()
    {
        creds
            .env
            .insert("AWS_ACCOUNT_ID".to_string(), account.to_string());
    }
    creds
}

/// Gets new credentials from the provider, bypassing the cache. `renew`
/// makes providers that keep credentials of their own (console sign-in)
/// renew them rather than hand out the stored ones.
async fn fetch(
    config: &Config,
    profile: &Profile,
    ttl: Option<jiff::SignedDuration>,
    renew: bool,
) -> Result<Credentials> {
    let integration = config.integration(&profile.integration)?;
    let fresh = match (integration, &profile.target) {
        (
            Integration::AwsSso(c),
            Target::Aws {
                account_id,
                role_name,
                ..
            },
        ) => aws::sso::credentials(&profile.integration, c, account_id, role_name).await?,
        (Integration::AwsSso(c), Target::AwsChained { label, account_id }) => {
            aws::sso::chained_credentials(
                &profile.integration,
                c,
                (label, account_id),
                &profile.id,
                ttl,
            )
            .await?
        }
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, .. }) => {
            aws::cross_partition::cross_partition_credentials(&profile.integration, c, label, ttl)
                .await?
        }
        (Integration::AwsIam(c), Target::AwsIamSession { account_id }) => {
            // A key replaced by one of another account must not serve the
            // profile synced for the first. Roles need no such check: STS
            // decides whether the key may assume them.
            match aws::iam::account_id(&profile.integration)? {
                Some(stored) if stored != *account_id => {
                    return Err(anyhow::anyhow!(
                        "'{}' is signed in with a key of another account than when {} was synced; run `fob sync`",
                        profile.integration,
                        profile.id
                    )
                    .into());
                }
                _ => {}
            }
            aws::iam::session_credentials(&profile.integration, c, &profile.id, ttl, renew).await?
        }
        (Integration::AwsIam(c), Target::AwsIamRole { label, .. }) => {
            aws::iam::role_credentials(&profile.integration, c, label, &profile.id, ttl).await?
        }
        (Integration::AwsLogin(c), Target::AwsLogin { account_id }) => {
            let creds = aws::login::credentials(&profile.integration, c, renew).await?;
            if aws::login::account_id(&profile.integration)?.as_ref() != Some(account_id) {
                return Err(anyhow::anyhow!(
                    "'{}' is signed in to another account than when {} was synced; run `fob sync`",
                    profile.integration,
                    profile.id
                )
                .into());
            }
            creds
        }
        (Integration::AwsLogin(c), Target::AwsLoginRole { label, .. }) => {
            aws::login::role_credentials(&profile.integration, c, label, &profile.id, ttl).await?
        }
        (Integration::Command(c), Target::Command { .. }) => {
            command::credentials(&profile.integration, c, &profile.id, ttl.or(c.ttl)).await?
        }
        (Integration::Gcp(c), Target::Gcp { project_id, .. }) => {
            gcp::user_credentials(&profile.integration, c, project_id).await?
        }
        (Integration::Gcp(c), Target::GcpServiceAccount { label, .. }) => {
            gcp::service_account_credentials(&profile.integration, c, label, ttl).await?
        }
        (
            Integration::Azure(c),
            Target::Azure {
                subscription_id,
                tenant_id,
                ..
            },
        ) => azure::credentials(&profile.integration, c, subscription_id, tenant_id).await?,
        (
            Integration::Cloudflare(c),
            Target::Cloudflare {
                account_id,
                template,
                ..
            },
        ) => {
            let c = match ttl {
                Some(ttl) => {
                    let mut c = c.clone();
                    c.ttl = ttl;
                    c.templates.values_mut().for_each(|t| t.ttl = None);
                    std::borrow::Cow::Owned(c)
                }
                None => std::borrow::Cow::Borrowed(c),
            };
            cloudflare::credentials(&profile.integration, &c, &profile.id, account_id, template)
                .await?
        }
        _ => {
            return Err(anyhow::anyhow!(
                "profile '{}' does not match integration type '{}'; run `fob sync`",
                profile.id,
                integration.kind()
            )
            .into());
        }
    };
    Ok(fresh)
}

/// Credentials that can be revoked on their own.
#[derive(Debug)]
pub struct Revocable {
    pub credentials: Credentials,
    /// What [`revoke_token`] takes.
    pub token_id: String,
}

/// Mints credentials for one command and does not cache them, so they can be
/// revoked with [`revoke_token`] when the command ends. Only Cloudflare
/// tokens can be revoked early.
pub async fn one_off_credentials(
    config: &Config,
    profile: &Profile,
    ttl: Option<jiff::SignedDuration>,
) -> Result<Revocable> {
    if !matches!(profile.target, Target::Cloudflare { .. }) {
        return Err(anyhow::anyhow!(
            "only Cloudflare tokens can be revoked when the command ends; {} expires on its own",
            profile.id
        )
        .into());
    }
    let mut credentials = fetch(config, profile, ttl, true).await?;
    credentials.issued_at = Some(Timestamp::now());
    let token_id = credentials
        .token_id
        .clone()
        .with_context(|| format!("the credentials of {} cannot be revoked", profile.id))?;
    Ok(Revocable {
        credentials,
        token_id,
    })
}

/// Revokes one set of credentials from [`one_off_credentials`]; returns
/// whether they were still there to revoke.
pub async fn revoke_token(config: &Config, profile: &Profile, token_id: &str) -> Result<bool> {
    match (config.integration(&profile.integration)?, &profile.target) {
        (Integration::Cloudflare(c), Target::Cloudflare { account_id, .. }) => {
            cloudflare::revoke_token(&profile.integration, c, account_id, token_id).await
        }
        _ => Ok(false),
    }
}

/// The partition an AWS profile's console opens in: the role ARN's for a
/// chained, cross-partition or IAM user's role, else the partition of the Region its
/// credentials come from (the portal's, or the IAM user's STS Region).
fn aws_console_partition(
    name: &str,
    integration: &Integration,
    target: &Target,
) -> anyhow::Result<Partition> {
    match (integration, target) {
        (Integration::AwsSso(c), Target::AwsChained { label, account_id }) => c
            .chained_role(label, account_id)
            .with_context(|| {
                format!("no chained role '{label}' in integration '{name}'; run `fob sync`")
            })?
            .partition(),
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, .. }) => c
            .cross_partition
            .get(label)
            .with_context(|| {
                format!("no cross-partition role '{label}' in integration '{name}'; run `fob sync`")
            })?
            .partition(),
        (Integration::AwsIam(c), Target::AwsIamRole { label, .. }) => c
            .roles
            .get(label)
            .with_context(|| format!("no role '{label}' in integration '{name}'; run `fob sync`"))?
            .partition(),
        (Integration::AwsLogin(c), Target::AwsLoginRole { label, .. }) => c
            .roles
            .get(label)
            .with_context(|| format!("no role '{label}' in integration '{name}'; run `fob sync`"))?
            .partition(),
        (Integration::Command(c), Target::Command { aws: true }) => {
            Partition::of_region(c.region.as_deref().unwrap_or("us-east-1"))
        }
        (Integration::AwsSso(c), _) => Partition::of_region(&c.sso_region),
        (Integration::AwsIam(c), _) => Partition::of_region(aws::iam::sts_region(c)),
        (Integration::AwsLogin(c), _) => aws::login::partition(c),
        _ => anyhow::bail!("not an AWS profile"),
    }
}

/// What `fob console` asks of an AWS console beyond the profile. Other
/// providers take none of it.
#[derive(Debug, Clone, Default)]
pub struct ConsoleOptions {
    /// How long the console session lasts (`SessionDuration`, 15 minutes to
    /// 12 hours), overriding `console_duration`. Identity Center roles and
    /// an IAM user's roles only: the federation endpoint refuses it for
    /// chained roles and for the IAM user's own (`GetFederationToken`)
    /// session, and cross-partition roles refuse it until it is confirmed
    /// that the endpoint accepts it for their credentials.
    pub duration: Option<jiff::SignedDuration>,
    /// The console page to open, as the path after the console host (`ec2`,
    /// `s3`, `cloudformation`).
    pub service: Option<String>,
    /// The Region the console opens in, overriding the profile's; it must
    /// be in the profile's partition.
    pub region: Option<String>,
}

/// Whether `fob console` needs credentials for this profile: AWS roles sign
/// in with them, an IAM user's own console session comes from its access key
/// and other providers' consoles need none, nor does a `command`
/// integration's own `console` URL.
pub fn console_needs_credentials(config: &Config, profile: &Profile) -> bool {
    console_signs_in(config, profile) && !matches!(profile.target, Target::AwsIamSession { .. })
}

/// Whether the profile's console URL is an AWS federation link, which signs
/// in by itself in any browser profile, so it may open in one of its own.
/// Other consoles rely on the browser's own sign-in, as does an `aws`
/// command's configured `console` URL.
pub fn console_signs_in(config: &Config, profile: &Profile) -> bool {
    let own_url = matches!(profile.target, Target::Command { .. })
        && matches!(
            config.integration(&profile.integration),
            Ok(Integration::Command(c)) if c.console.is_some()
        );
    profile.target.is_aws() && !own_url
}

/// The credentials to pass to [`console_url`]: always new ones, never cached,
/// where [`console_needs_credentials`] says the profile needs any, and none
/// otherwise. Without a `SessionDuration` the console session ends when they
/// expire, and cached credentials are handed out until five minutes before.
/// The new credentials also replace the cached ones.
pub async fn console_credentials(config: &Config, profile: &Profile) -> Result<Credentials> {
    if !console_needs_credentials(config, profile) {
        return Ok(Credentials::default());
    }
    credentials(config, profile, false, None).await
}

/// The console session length to ask for: `--duration`, else the
/// configured `console_duration` (Identity Center roles and an IAM user's
/// roles), else none. Fails where the federation endpoint would refuse one.
fn console_session_duration(
    integration: &Integration,
    profile: &Profile,
    options: &ConsoleOptions,
) -> anyhow::Result<Option<jiff::SignedDuration>> {
    let duration = match (integration, &profile.target) {
        (Integration::AwsSso(c), Target::Aws { .. }) => options.duration.or(c.console_duration),
        (Integration::AwsIam(c), Target::AwsIamRole { label, .. }) => options
            .duration
            .or(c.roles.get(label).and_then(|role| role.console_duration)),
        // The federation endpoint takes SessionDuration for AssumeRole*
        // credentials unless they come from role chaining. Whether it counts
        // AssumeRoleWithWebIdentity with a token that role credentials
        // requested as chaining is not documented and not tried, so the
        // length is refused until it is; `duration` (up to 12 hours) sets
        // the console session's length instead. The integration's
        // `console_duration` is for its Identity Center roles.
        (_, Target::AwsCrossPartition { .. }) if options.duration.is_some() => anyhow::bail!(
            "a cross-partition role's console session cannot be given a length yet: whether the \
             AWS federation endpoint accepts SessionDuration for credentials from a web identity \
             token that a role requested has not been confirmed, so it lasts as long as the \
             role's credentials (its `duration`, up to 12 hours)"
        ),
        // `console_duration` on an aws-sso integration is for its Identity
        // Center roles only.
        (_, Target::AwsChained { .. }) if options.duration.is_some() => anyhow::bail!(
            "a chained role's console session cannot be given a length: the AWS federation \
             endpoint refuses SessionDuration for credentials from role chaining, so it lasts \
             as long as the role's credentials (`duration`, at most an hour)"
        ),
        (_, Target::AwsLoginRole { .. }) if options.duration.is_some() => anyhow::bail!(
            "a console sign-in role's console session cannot be given a length: the AWS \
             federation endpoint refuses SessionDuration for credentials from role chaining, so \
             it lasts as long as the role's credentials (`duration`, at most an hour)"
        ),
        // Whatever the program's credentials are, the federation endpoint
        // decides whether it takes a length for them.
        (Integration::Command(_), Target::Command { .. }) => options.duration,
        (_, Target::AwsLogin { .. }) if options.duration.is_some() => anyhow::bail!(
            "a console sign-in's own console session cannot be given a length: its \
             credentials are not from AssumeRole, which the AWS federation endpoint takes \
             SessionDuration for"
        ),
        (_, Target::AwsIamSession { .. }) if options.duration.is_some() => anyhow::bail!(
            "an IAM user's own console session cannot be given a length: the AWS federation \
             endpoint refuses SessionDuration for GetFederationToken credentials, so it lasts \
             the integration's `session_duration`; use one of its roles for another length"
        ),
        _ => None,
    };
    if let Some(duration) = duration {
        aws::console::check_console_duration(duration)?;
    }
    Ok(duration)
}

/// Checks `options` against the profile, so `fob console` can refuse them
/// before it gets any credentials. [`console_url`] checks them too.
pub fn check_console_options(
    config: &Config,
    profile: &Profile,
    options: &ConsoleOptions,
) -> Result<()> {
    let integration = config.integration(&profile.integration)?;
    if !profile.target.is_aws() {
        if options.duration.is_some() || options.service.is_some() || options.region.is_some() {
            return Err(anyhow::anyhow!(
                "a console session length, service and Region apply only to AWS profiles, not {}",
                profile.id
            )
            .into());
        }
        return Ok(());
    }
    console_session_duration(integration, profile, options)?;
    if let Some(service) = &options.service {
        aws::console::check_service(service)?;
    }
    if let Some(region) = &options.region {
        aws_console_partition(&profile.integration, integration, &profile.target)?
            .check_region(region)?;
    }
    Ok(())
}

/// Returns a URL that opens the provider's web console as this profile.
/// `creds` come from [`console_credentials`].
pub async fn console_url(
    config: &Config,
    profile: &Profile,
    creds: &Credentials,
    options: &ConsoleOptions,
) -> Result<String> {
    check_console_options(config, profile, options)?;
    let integration = config.integration(&profile.integration)?;
    let session_duration = console_session_duration(integration, profile, options)?;
    let service = options.service.as_deref();
    let region = options.region.as_deref();
    Ok(match (integration, &profile.target) {
        (Integration::AwsSso(c), target @ (Target::Aws { .. } | Target::AwsChained { .. })) => {
            let request = aws::console::ConsoleRequest {
                partition: aws_console_partition(&profile.integration, integration, target)?,
                home_region: Some(&c.sso_region),
                region: region.or(match target {
                    Target::Aws { .. } => c.region.as_deref(),
                    _ => creds.env.get("AWS_REGION").map(String::as_str),
                }),
                service,
                session_duration,
            };
            aws::console::console_url(creds, &request).await?
        }
        (Integration::AwsSso(c), target @ Target::AwsCrossPartition { label, .. }) => {
            let request = cross_partition_console_request(
                &profile.integration,
                integration,
                c,
                label,
                target,
                creds,
                options,
                session_duration,
            )?;
            aws::console::console_url(creds, &request).await?
        }
        (Integration::AwsIam(c), target @ Target::AwsIamSession { .. }) => {
            let partition = aws_console_partition(&profile.integration, integration, target)?;
            let region = region.or(c.region.as_deref());
            aws::iam::console_url(&profile.integration, c, partition, region, service).await?
        }
        (Integration::AwsIam(c), target @ Target::AwsIamRole { .. }) => {
            let request = aws::console::ConsoleRequest {
                partition: aws_console_partition(&profile.integration, integration, target)?,
                home_region: c.region.as_deref(),
                region: region.or(creds.env.get("AWS_REGION").map(String::as_str)),
                service,
                session_duration,
            };
            aws::console::console_url(creds, &request).await?
        }
        (
            Integration::AwsLogin(c),
            target @ (Target::AwsLogin { .. } | Target::AwsLoginRole { .. }),
        ) => {
            let request = aws::console::ConsoleRequest {
                partition: aws_console_partition(&profile.integration, integration, target)?,
                home_region: Some(&c.login_region),
                region: region.or(creds.env.get("AWS_REGION").map(String::as_str)),
                service,
                session_duration,
            };
            aws::console::console_url(creds, &request).await?
        }
        (Integration::Gcp(_), Target::Gcp { project_id, .. }) => {
            gcp::console_url(&profile.integration, Some(project_id))?
        }
        (Integration::Gcp(_), Target::GcpServiceAccount { project_id, .. }) => {
            gcp::console_url(&profile.integration, project_id.as_deref())?
        }
        (
            Integration::Azure(c),
            Target::Azure {
                subscription_id,
                tenant_id,
                ..
            },
        ) => azure::console_url(c.cloud, subscription_id, tenant_id),
        (Integration::Cloudflare(_), Target::Cloudflare { account_id, .. }) => {
            cloudflare::console_url(account_id)
        }
        (Integration::Command(c), Target::Command { aws }) => match command::console_url(c) {
            Some(url) => url,
            None if *aws => {
                let request = aws::console::ConsoleRequest {
                    partition: aws_console_partition(
                        &profile.integration,
                        integration,
                        &profile.target,
                    )?,
                    home_region: c.region.as_deref(),
                    region: region.or(c.region.as_deref()),
                    service,
                    session_duration,
                };
                aws::console::console_url(creds, &request).await?
            }
            None => {
                return Err(anyhow::anyhow!(
                    "no console URL known for '{}'; set `console` in its config",
                    profile.integration
                )
                .into());
            }
        },
        (Integration::Token(c), Target::Token {}) => token::console_url(c)?.ok_or_else(|| {
            anyhow::anyhow!(
                "no console URL known for '{}'; set `console` in its config",
                profile.integration
            )
        })?,
        (Integration::GitHub(_), Target::GitHub { .. }) => "https://github.com".to_string(),
        _ => {
            return Err(anyhow::anyhow!(
                "profile '{}' does not match integration type '{}'; run `fob sync`",
                profile.id,
                integration.kind()
            )
            .into());
        }
    })
}

/// The console sign-in for a cross-partition role: the destination
/// partition's federation endpoint, with the console in `--region` or else
/// the exported destination Region, so the sign-in host is the destination
/// partition's too.
#[allow(clippy::too_many_arguments)]
fn cross_partition_console_request<'a>(
    name: &str,
    integration: &Integration,
    config: &'a crate::config::AwsSsoConfig,
    label: &str,
    target: &Target,
    creds: &'a Credentials,
    options: &'a ConsoleOptions,
    session_duration: Option<jiff::SignedDuration>,
) -> anyhow::Result<aws::console::ConsoleRequest<'a>> {
    let role = config.cross_partition.get(label).with_context(|| {
        format!("no cross-partition role '{label}' in integration '{name}'; run `fob sync`")
    })?;
    Ok(aws::console::ConsoleRequest {
        partition: aws_console_partition(name, integration, target)?,
        home_region: Some(&role.region),
        region: options
            .region
            .as_deref()
            .or(creds.env.get("AWS_REGION").map(String::as_str))
            .or(Some(&role.region)),
        service: options.service.as_deref(),
        session_duration,
    })
}

/// How long a sign-in that cannot renew itself must still last for `fob login`
/// to keep it.
const KEEP_MARGIN: jiff::SignedDuration = jiff::SignedDuration::from_mins(15);

/// Whether `fob login` can keep the stored sign-in instead of opening the
/// browser again, as granted does: it works (checked as `fob check` does, so
/// it may renew), matches the configured portal, client, or tenant, and does
/// not end within `KEEP_MARGIN`. Returns the check's description when it can.
///
/// Only the browser sign-ins (Identity Center, console sign-in, Google,
/// Azure and Cloudflare OAuth) are kept; for the others `fob login` is how a
/// key or token is replaced. A console sign-in is kept only for the
/// configured Region, a Google or Cloudflare one only for the configured
/// OAuth client, and an Azure one only for the configured tenant.
pub async fn keepable_sign_in(name: &str, integration: &Integration) -> Option<String> {
    let matches = match integration {
        Integration::AwsSso(config) => aws::sso::session_matches(name, config),
        Integration::AwsLogin(config) => aws::login::session_matches(name, config),
        Integration::Gcp(config) => gcp::session_matches(name, config),
        Integration::Azure(config) => azure::session_matches(name, config),
        Integration::Cloudflare(config) if config.uses_oauth() => {
            cloudflare::oauth::session_matches(name, config)
        }
        Integration::GitHub(config) if config.sign_in != crate::config::GitHubSignIn::Token => {
            github::session_matches(name, config)
        }
        _ => return None,
    };
    if !matches.unwrap_or(false) {
        return None;
    }
    match sign_in(name, integration) {
        Ok(SignIn::Token) => {}
        Ok(SignIn::Session {
            expires_at,
            refreshable,
        }) if refreshable || expires_at > Timestamp::now().saturating_add(KEEP_MARGIN).ok()? => {}
        _ => return None,
    }
    match check_sign_in(name, integration).await {
        Ok(detail) => Some(detail),
        Err(e) => {
            tracing::debug!("not keeping the stored sign-in of '{name}': {e:#}");
            None
        }
    }
}

/// Checks that an integration's stored sign-in works, without signing in.
pub async fn check_sign_in(name: &str, integration: &Integration) -> Result<String> {
    match integration {
        Integration::AwsSso(config) => aws::sso::check(name, config).await,
        Integration::AwsIam(config) => aws::iam::check(name, config).await,
        Integration::AwsLogin(config) => aws::login::check(name, config).await,
        Integration::Gcp(config) => gcp::check(name, config).await,
        Integration::Azure(config) => azure::check(name, config).await,
        Integration::Cloudflare(config) => cloudflare::check(name, config).await,
        Integration::Token(config) => token::check(name, config).await,
        Integration::Command(config) => command::check(name, config).await,
        Integration::GitHub(config) => github::check(name, config).await,
    }
}

/// Gets a profile's credentials and proves they work; returns what they act as.
pub async fn check_profile(config: &Config, profile: &Profile) -> Result<String> {
    let creds = credentials(config, profile, true, None).await?;
    let integration = config.integration(&profile.integration)?;
    match (integration, &profile.target) {
        (Integration::AwsSso(c), Target::Aws { .. } | Target::AwsChained { .. }) => {
            let region = creds
                .env
                .get("AWS_REGION")
                .cloned()
                .unwrap_or_else(|| c.sso_region.clone());
            Ok(format!(
                "acts as {}",
                aws::sts::caller_identity(&creds, &region).await?.arn
            ))
        }
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, .. }) => {
            // The destination partition's STS: the credentials work nowhere
            // else.
            let role = c.cross_partition.get(label).ok_or_else(|| {
                anyhow::anyhow!(
                    "no cross-partition role '{label}' in integration '{}'; run `fob sync`",
                    profile.integration
                )
            })?;
            Ok(format!(
                "acts as {}",
                aws::sts::caller_identity(&creds, &role.region).await?.arn
            ))
        }
        (Integration::AwsIam(c), Target::AwsIamSession { .. } | Target::AwsIamRole { .. }) => {
            let region = creds
                .env
                .get("AWS_REGION")
                .cloned()
                .or_else(|| c.region.clone())
                .unwrap_or_else(|| "us-east-1".to_string());
            Ok(format!(
                "acts as {}",
                aws::sts::caller_identity(&creds, &region).await?.arn
            ))
        }
        (Integration::Command(c), Target::Command { aws: true }) => Ok(format!(
            "acts as {}",
            aws::sts::caller_identity(&creds, c.region.as_deref().unwrap_or("us-east-1"))
                .await?
                .arn
        )),
        (Integration::Command(_), Target::Command { aws: false }) => {
            let names: Vec<&str> = creds.env.keys().map(String::as_str).collect();
            Ok(format!(
                "the program printed {} (not checked with a provider)",
                names.join(", ")
            ))
        }
        (Integration::AwsLogin(c), Target::AwsLogin { .. } | Target::AwsLoginRole { .. }) => {
            Ok(format!(
                "acts as {}",
                aws::sts::caller_identity(&creds, &c.login_region)
                    .await?
                    .arn
            ))
        }
        (Integration::Gcp(_), Target::Gcp { .. } | Target::GcpServiceAccount { .. }) => {
            gcp::check_token(&creds).await
        }
        (Integration::Azure(c), Target::Azure { .. }) => azure::check_subscription(c, &creds).await,
        (Integration::Cloudflare(c), Target::Cloudflare { account_id, .. }) => {
            let token = creds
                .env
                .get("CLOUDFLARE_API_TOKEN")
                .ok_or_else(|| anyhow::anyhow!("no token in the credentials"))?;
            cloudflare::check_token(c, account_id, token).await?;
            Ok("minted token active".to_string())
        }
        (Integration::Token(_), Target::Token {})
        | (Integration::GitHub(_), Target::GitHub { .. }) => {
            check_sign_in(&profile.integration, integration).await
        }
        _ => Err(anyhow::anyhow!(
            "profile '{}' does not match its integration; run `fob sync`",
            profile.id
        )
        .into()),
    }
}

/// What revoking a profile did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoked {
    /// This many minted tokens were deleted at the provider.
    Tokens(usize),
    /// The provider cannot revoke these credentials early; only the cache was cleared.
    CacheOnly,
}

/// How long to wait for a command that is getting a profile's credentials.
const REVOKE_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Revokes what omnifob handed out for a profile and clears its cache, which
/// stays cleared when the provider fails to revoke.
pub async fn revoke(config: &Config, profile: &Profile) -> Result<Revoked> {
    let integration = config.integration(&profile.integration)?;
    // Not while a command gets new credentials for it, which would cache
    // them afterwards and mint a token this does not see.
    let lock = store::try_lock(&format!("credentials-{}", profile.id), REVOKE_LOCK_TIMEOUT).await?;
    if lock.is_none() {
        // One that takes longer must not cache them, at the price of the
        // integration's other profiles.
        crate::cache::invalidate(&profile.integration)?;
    }
    store::delete(&store::credentials_key(&profile.id))?;
    let revoked = match (integration, &profile.target) {
        (Integration::Cloudflare(c), Target::Cloudflare { account_id, .. }) => Revoked::Tokens(
            cloudflare::revoke(
                &profile.integration,
                c,
                Some(&profile.id),
                std::slice::from_ref(account_id),
            )
            .await?,
        ),
        // The session profile hands out the kept session itself.
        (Integration::AwsIam(_), Target::AwsIamSession { .. }) => {
            aws::iam::forget_session(&profile.integration).await?;
            Revoked::CacheOnly
        }
        _ => Revoked::CacheOnly,
    };
    Ok(revoked)
}

/// The keys an integration's sign-in is stored under, the same number and
/// order for every name, and how many of the first hold the sign-in itself
/// rather than something that only helps the next one.
fn sign_in_keys(name: &str, integration: &Integration) -> (Vec<String>, usize) {
    match integration {
        Integration::AwsSso(_) => (aws::sso::keys(name), 1),
        Integration::AwsIam(_) => (aws::iam::keys(name), 1),
        Integration::AwsLogin(_) => (aws::login::keys(name), 1),
        Integration::Gcp(_) => (gcp::keys(name), 1),
        Integration::Azure(_) => (azure::keys(name), 1),
        Integration::GitHub(_) => (github::keys(name), 1),
        Integration::Cloudflare(_) => (cloudflare::keys(name), 2),
        Integration::Token(_) => (token::keys(name), 1),
        Integration::Command(_) => (Vec::new(), 0),
    }
}

/// An integration's stored sign-in being renamed: it is under both names
/// until [`finish`](Self::finish) deletes the old one or
/// [`undo`](Self::undo) the new one. Whoever renames changes the config in
/// between. A note in the state directory says so meanwhile: when the
/// process is killed, the next rename knows the copies for what they are,
/// and [`resume`](Self::resume) finishes one the config already has.
pub struct SignInRename {
    old: String,
    new: String,
    /// The keys, from and to.
    keys: Vec<(String, String)>,
    cloudflare: bool,
    moved: bool,
    _locks: (store::Lock, Option<store::Lock>),
}

/// The note on a rename under way from `old`: its new name.
fn rename_note(old: &str) -> anyhow::Result<std::path::PathBuf> {
    let dir = crate::paths::state_dir()?.join("renaming");
    Ok(crate::files::key_file(&dir, old, ""))
}

/// Whether a rename from `old` to `new` was started and not finished.
fn rename_is_under_way(old: &str, new: &str) -> bool {
    rename_note(old)
        .and_then(|file| Ok(std::fs::read_to_string(file)?))
        .is_ok_and(|noted| noted == new)
}

impl SignInRename {
    async fn lock(old: &str, new: &str, integration: &Integration) -> anyhow::Result<Self> {
        // In one order, so two renames never wait for each other.
        let first = sign_in::lock(old.min(new), sign_in::FOR_A_PERSON).await?;
        let second = match old == new {
            true => None,
            false => Some(sign_in::lock(old.max(new), sign_in::FOR_A_PERSON).await?),
        };
        let (from, _) = sign_in_keys(old, integration);
        let (to, _) = sign_in_keys(new, integration);
        Ok(Self {
            old: old.to_string(),
            new: new.to_string(),
            keys: from.into_iter().zip(to).collect(),
            cloudflare: matches!(integration, Integration::Cloudflare(_)),
            moved: false,
            _locks: (first, second),
        })
    }

    /// Copies the sign-in to `new`, or fails with nothing changed. It also
    /// fails when a sign-in is stored there that is not such a copy.
    pub async fn begin(old: &str, new: &str, integration: &Integration) -> anyhow::Result<Self> {
        let mut rename = Self::lock(old, new, integration).await?;
        let sign_ins = sign_in_keys(old, integration).1;
        let ours = old == new || rename_is_under_way(old, new);
        let mut values = Vec::new();
        for (i, (from, to)) in rename.keys.iter().enumerate() {
            let value = store::get::<serde_json::Value>(from)?;
            if i < sign_ins {
                let there = store::get::<serde_json::Value>(to)?;
                if !ours && there.is_some() && there != value {
                    anyhow::bail!(
                        "a sign-in is still stored under '{new}', from an integration the config no longer has; \
                         pick another name, or add '{new}' again and run `fob logout {new}`"
                    );
                }
                rename.moved |= value.is_some();
            }
            values.push((to.clone(), value));
        }
        if old == new {
            return Ok(rename);
        }
        if rename.cloudflare && !ours {
            cloudflare::check_catalog_is_free(old, new)?;
        }
        let copied = rename_note(old)
            .and_then(|note| crate::files::write_private(&note, new))
            .and_then(|()| {
                crate::cache::replacing_sign_in(new, || {
                    if rename.cloudflare {
                        cloudflare::copy_catalog(old, new)?;
                    }
                    for (to, value) in &values {
                        match value {
                            Some(value) => store::set(to, value)?,
                            // What an earlier integration of that name left.
                            None => drop(store::delete(to)?),
                        }
                    }
                    Ok(())
                })
            });
        if let Err(e) = copied {
            return Err(match rename.undo() {
                Ok(()) => e,
                Err(left) => e.context(format!(
                    "part of the sign-in is left under '{new}' ({left:#}); renaming again replaces it"
                )),
            });
        }
        Ok(rename)
    }

    /// A rename to `new` that was stopped, or failed, after the config had
    /// the new name; `None` when there is none.
    pub async fn resume(
        old: &str,
        new: &str,
        integration: &Integration,
    ) -> anyhow::Result<Option<Self>> {
        if old == new || !rename_is_under_way(old, new) {
            return Ok(None);
        }
        let mut rename = Self::lock(old, new, integration).await?;
        for (_, to) in &rename.keys[..sign_in_keys(new, integration).1] {
            rename.moved |= store::get::<serde_json::Value>(to)?.is_some();
        }
        Ok(Some(rename))
    }

    /// Whether there was a sign-in.
    pub fn moved(&self) -> bool {
        self.moved
    }

    /// Deletes what is stored under the old name, the rest also when part
    /// of it fails.
    pub fn finish(self) -> anyhow::Result<()> {
        if self.old == self.new {
            return Ok(());
        }
        ended::rename(&self.old, &self.new);
        crate::cache::replacing_sign_in(&self.old, || {
            let mut result = Ok(());
            if self.cloudflare {
                // Once more, for a token minted under the old name since.
                result = cloudflare::rename_catalog(&self.old, &self.new);
            }
            for (from, to) in &self.keys {
                result = result.and(store::delete_original(from, to));
            }
            result
        })?;
        self.forget_note()
    }

    /// Deletes the copies.
    pub fn undo(self) -> anyhow::Result<()> {
        if self.old == self.new {
            return Ok(());
        }
        crate::cache::replacing_sign_in(&self.new, || {
            let mut result = Ok(());
            if self.cloudflare {
                cloudflare::forget_catalog(&self.new);
            }
            for (from, to) in &self.keys {
                result = result.and(store::delete_original(to, from));
            }
            result
        })?;
        self.forget_note()
    }

    fn forget_note(&self) -> anyhow::Result<()> {
        let note = rename_note(&self.old)?;
        match std::fs::remove_file(&note) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", note.display()))
            }
            _ => Ok(()),
        }
    }
}

/// Moves an integration's stored sign-in to a new integration name; returns
/// whether there was one. To change a config along with it, use
/// [`SignInRename`].
pub async fn rename_sign_in(
    old: &str,
    new: &str,
    integration: &Integration,
) -> anyhow::Result<bool> {
    let rename = SignInRename::begin(old, new, integration).await?;
    let moved = rename.moved();
    rename.finish()?;
    Ok(moved)
}

/// Makes every cached credential in the keychain unusable, also those of
/// profiles and integrations that are not known here, those another config
/// or state directory cached, and those a running command is about to cache.
/// The kept sessions of IAM users go too; sign-ins stay.
///
/// What tokens the provider can revoke is up to [`revoke_all`], and deleting
/// the entries, which saves space, to [`forget_credentials`].
pub fn invalidate_cached_credentials() -> anyhow::Result<()> {
    crate::cache::invalidate_store()
}

/// What [`forget_credentials`] did with the entries it was asked to delete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Forgotten {
    pub deleted: usize,
    pub absent: usize,
    /// Still in the keychain.
    pub failed: usize,
}

/// Deletes the cached credentials of every profile in `profiles`, going on
/// past those the keychain fails to delete.
pub fn forget_credentials<'a>(profiles: impl IntoIterator<Item = &'a Profile>) -> Forgotten {
    let mut forgotten = Forgotten::default();
    for profile in profiles {
        match store::delete(&store::credentials_key(&profile.id)) {
            Ok(true) => forgotten.deleted += 1,
            Ok(false) => forgotten.absent += 1,
            Err(e) => {
                tracing::debug!("cached credentials of {}: {e:#}", profile.id);
                forgotten.failed += 1;
            }
        }
    }
    forgotten
}

/// Drops cached credentials of the profiles in `before` that are not in
/// `after` unchanged, so a sync that loses a profile (an assignment removed,
/// a role taken out of the config, an integration deleted) leaves no
/// credentials behind in the keychain. A profile whose id stays but whose
/// target changed (a chained or IAM user's role moved to another account)
/// loses them too: they belong to the old target, and would otherwise be
/// handed out labelled with the new one's account. Returns how many
/// profiles' credentials were dropped.
pub fn forget_removed_credentials<'a>(
    before: impl IntoIterator<Item = &'a Profile>,
    after: impl IntoIterator<Item = &'a Profile>,
) -> usize {
    let kept: std::collections::BTreeMap<&str, &Profile> =
        after.into_iter().map(|p| (p.id.as_str(), p)).collect();
    let mut removed = 0;
    for profile in before {
        if kept.get(profile.id.as_str()) != Some(&profile) {
            removed += 1;
            if let Err(e) = store::delete(&store::credentials_key(&profile.id)) {
                tracing::warn!(
                    "could not delete the cached credentials of {}: {e:#}",
                    profile.id
                );
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standing_follows_expiry_and_renewal() {
        let now = Timestamp::now();
        let session = |expires_at, refreshable| SignIn::Session {
            expires_at,
            refreshable,
        };
        let later = now + jiff::SignedDuration::from_secs(1);
        assert_eq!(SignIn::Token.standing(now), Standing::SignedIn);
        for reason in [
            SignedOutReason::NotSignedIn,
            SignedOutReason::Ended,
            SignedOutReason::OlderRelease,
        ] {
            assert_eq!(SignIn::SignedOut(reason).standing(now), Standing::SignedOut);
        }
        assert_eq!(session(later, false).standing(now), Standing::SignedIn);
        assert_eq!(session(later, true).standing(now), Standing::SignedIn);
        // At its expiry a session is over, unless it may renew.
        assert_eq!(session(now, false).standing(now), Standing::SignedOut);
        assert_eq!(session(now, true).standing(now), Standing::NeedsCheck);
    }

    #[test]
    fn roles_that_need_mfa_keep_their_lifetime_under_a_cap() {
        let config = Config::parse(
            "[integrations.a]\ntype = \"aws-sso\"\nstart_url = \"https://a.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n\
             [integrations.a.chained.plain]\nvia_account_id = \"111111111111\"\nvia_role = \"Admin\"\nrole_name = \"R\"\naccounts = [\"222222222222\"]\nduration = \"1h\"\n\
             [integrations.a.chained.mfa]\nvia_account_id = \"111111111111\"\nvia_role = \"Admin\"\nrole_name = \"M\"\naccounts = [\"222222222222\"]\nmfa_serial = \"arn:aws:iam::111111111111:mfa/me\"\n",
        )
        .unwrap();
        let chained = |label: &str| {
            Profile::new(
                "a",
                "x",
                label,
                Target::AwsChained {
                    label: label.into(),
                    account_id: "222222222222".into(),
                },
            )
        };
        let max = jiff::SignedDuration::from_mins(15);
        assert_eq!(
            chosen_lifetime(&config, &chained("plain")),
            Some(jiff::SignedDuration::from_hours(1))
        );
        assert_eq!(capped_ttl(&config, &chained("plain"), None, max), Some(max));
        // Each capped request would ask for a code, which nobody can give
        // an agent.
        assert_eq!(chosen_lifetime(&config, &chained("mfa")), None);
        assert!(asks_for_a_code(&config, &chained("mfa")));
        assert!(!asks_for_a_code(&config, &chained("plain")));
        assert_eq!(capped_ttl(&config, &chained("mfa"), None, max), None);

        let config = Config::parse(
            "[integrations.u]\ntype = \"aws-iam\"\nmfa_serial = \"arn:aws:iam::111111111111:mfa/me\"\n\
             [integrations.u.roles.session]\nrole_arn = \"arn:aws:iam::222222222222:role/S\"\n\
             [integrations.u.roles.key]\nrole_arn = \"arn:aws:iam::222222222222:role/K\"\nno_session = true\n\
             [integrations.c]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n\
             [integrations.c.roles.plain]\nrole_arn = \"arn:aws:iam::222222222222:role/P\"\n\
             [integrations.c.roles.mfa]\nrole_arn = \"arn:aws:iam::222222222222:role/M\"\nmfa_serial = \"arn:aws:iam::111111111111:mfa/me\"\n",
        )
        .unwrap();
        let role = |integration: &str, label: &str| {
            let target = if integration == "u" {
                Target::AwsIamRole {
                    label: label.into(),
                    account_id: "222222222222".into(),
                }
            } else {
                Target::AwsLoginRole {
                    label: label.into(),
                    account_id: "222222222222".into(),
                }
            };
            Profile::new(integration, "x", label, target)
        };
        // Assumed with the session, whose code was asked for once.
        assert!(chosen_lifetime(&config, &role("u", "session")).is_some());
        assert_eq!(chosen_lifetime(&config, &role("u", "key")), None);
        assert!(chosen_lifetime(&config, &role("c", "plain")).is_some());
        assert_eq!(chosen_lifetime(&config, &role("c", "mfa")), None);
        let session = Profile::new(
            "u",
            "x",
            "s",
            Target::AwsIamSession {
                account_id: "1".into(),
            },
        );
        assert_eq!(chosen_lifetime(&config, &session), None);
        for asks in [role("u", "key"), role("c", "mfa"), session] {
            assert!(asks_for_a_code(&config, &asks), "{}", asks.id);
        }
        assert!(!asks_for_a_code(&config, &role("u", "session")));
        assert!(!asks_for_a_code(&config, &role("c", "plain")));
    }

    #[test]
    fn profiles_that_go_away_lose_their_cached_credentials() {
        let _cx = crate::Context::builder()
            .keychain(store::Keychain::Memory)
            .build()
            .enter();
        let profile = |integration: &str, account: &str| {
            Profile::new(
                integration,
                account,
                "Admin",
                Target::Aws {
                    account_id: "111111111111".into(),
                    account_name: account.into(),
                    role_name: "Admin".into(),
                },
            )
        };
        let kept = profile("prune", "kept");
        let gone = profile("prune", "gone");
        let removed_integration = profile("prune-removed", "a");
        let never_cached = profile("prune", "never");
        for p in [&kept, &gone, &removed_integration] {
            store::set(&store::credentials_key(&p.id), &Credentials::default()).unwrap();
        }
        let cached = |p: &Profile| {
            store::get::<Credentials>(&store::credentials_key(&p.id))
                .unwrap()
                .is_some()
        };

        let before = [&kept, &gone, &removed_integration, &never_cached];
        let after = [profile("prune", "kept"), profile("prune", "new")];
        let removed = forget_removed_credentials(before, &after);
        assert_eq!(removed, 3);
        assert!(cached(&kept));
        assert!(!cached(&gone));
        assert!(!cached(&removed_integration));
        // Nothing to drop when nothing went away.
        assert_eq!(forget_removed_credentials(&after, &after), 0);
        assert!(cached(&kept));

        // A role whose ARN moved to another account keeps its id, but its
        // credentials are the old account's.
        let role = |account: &str| {
            Profile::new(
                "prune",
                "ops",
                "Deploy",
                Target::AwsChained {
                    label: "ops".into(),
                    account_id: account.into(),
                },
            )
        };
        let (old, moved) = (role("222222222222"), role("333333333333"));
        assert_eq!(old.id, moved.id);
        store::set(&store::credentials_key(&old.id), &Credentials::default()).unwrap();
        assert_eq!(forget_removed_credentials([&old], [&old]), 0);
        assert!(cached(&old));
        assert_eq!(forget_removed_credentials([&old], [&moved]), 1);
        assert!(!cached(&moved));
    }

    #[test]
    fn console_partition_comes_from_the_role_arn() {
        let config = Config::parse(
            r#"
            [integrations.portal]
            type = "aws-sso"
            start_url = "https://acme.awsapps.com/start"
            sso_region = "eu-west-1"
            [integrations.portal.chained.audit]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_name = "Audit"
            accounts = ["222222222222"]

            [integrations.gov]
            type = "aws-sso"
            start_url = "https://gov.awsapps.com/start"
            sso_region = "us-gov-west-1"
            [integrations.gov.chained.audit]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_name = "Audit"
            accounts = ["222222222222"]

            [integrations.user]
            type = "aws-iam"
            region = "cn-north-1"
            [integrations.user.roles.cn]
            role_arn = "arn:aws-cn:iam::333333333333:role/Admin"
            "#,
        )
        .unwrap();
        let portal = config.integration("portal").unwrap();
        let gov = config.integration("gov").unwrap();
        let user = config.integration("user").unwrap();
        let chained = |label: &str| Target::AwsChained {
            label: label.into(),
            account_id: "222222222222".into(),
        };
        let cases = [
            (
                portal,
                Target::Aws {
                    account_id: "111111111111".into(),
                    account_name: "a".into(),
                    role_name: "Admin".into(),
                },
                Partition::Aws,
            ),
            (portal, chained("audit"), Partition::Aws),
            (gov, chained("audit"), Partition::UsGov),
            (
                user,
                Target::AwsIamSession {
                    account_id: "444444444444".into(),
                },
                Partition::China,
            ),
            (
                user,
                Target::AwsIamRole {
                    label: "cn".into(),
                    account_id: "333333333333".into(),
                },
                Partition::China,
            ),
        ];
        for (integration, target, partition) in cases {
            assert_eq!(
                aws_console_partition("i", integration, &target).unwrap(),
                partition,
                "{target:?}"
            );
        }
        let missing = aws_console_partition("portal", portal, &chained("missing")).unwrap_err();
        assert_eq!(
            missing.to_string(),
            "no chained role 'missing' in integration 'portal'; run `fob sync`"
        );
    }

    #[tokio::test]
    async fn cross_partition_profiles_are_aws_profiles_in_the_destination_partition() {
        let config = Config::parse(
            r#"
            [integrations.portal]
            type = "aws-sso"
            start_url = "https://acme.awsapps.com/start"
            sso_region = "us-east-1"
            console_duration = "4h"
            [integrations.portal.cross_partition.gov-audit]
            via_account_id = "111111111111"
            via_role = "AdministratorAccess"
            role_arn = "arn:aws-us-gov:iam::222222222222:role/Audit"
            audience = "omnifob"
            region = "us-gov-west-1"
            "#,
        )
        .unwrap();
        let target = Target::AwsCrossPartition {
            label: "gov-audit".into(),
            account_id: "222222222222".into(),
        };
        let profile = Profile::new("portal", "gov-audit", "Audit", target.clone());
        let portal = config.integration("portal").unwrap();

        assert_eq!(
            with_aws_account(&profile, Credentials::default())
                .env
                .get("AWS_ACCOUNT_ID")
                .map(String::as_str),
            Some("222222222222")
        );
        assert_eq!(
            aws_console_partition("portal", portal, &target).unwrap(),
            Partition::UsGov
        );
        assert!(console_needs_credentials(&config, &profile));
        // The integration's console_duration is for Identity Center roles;
        // the flag applies.
        let hours = |h| ConsoleOptions {
            duration: Some(jiff::SignedDuration::from_hours(h)),
            ..Default::default()
        };
        assert_eq!(
            console_session_duration(portal, &profile, &ConsoleOptions::default()).unwrap(),
            None
        );
        // Whether the federation endpoint takes SessionDuration for these
        // credentials is unconfirmed, so a length is refused.
        let error = check_console_options(&config, &profile, &hours(2)).unwrap_err();
        assert!(
            error.to_string().contains("cannot be given a length yet"),
            "{error}"
        );
        // A console Region must be in the destination partition.
        let region = |r: &str| ConsoleOptions {
            region: Some(r.into()),
            ..Default::default()
        };
        assert!(check_console_options(&config, &profile, &region("us-gov-east-1")).is_ok());
        assert!(check_console_options(&config, &profile, &region("us-east-1")).is_err());
    }

    /// The sign-in host and console for a commercial portal's role in each
    /// other partition: the destination partition's, in the destination
    /// Region unless `--region` names another one there.
    #[test]
    fn cross_partition_consoles_open_in_the_destination_partition() {
        let config = Config::parse(
            r#"
            [integrations.portal]
            type = "aws-sso"
            start_url = "https://acme.awsapps.com/start"
            sso_region = "us-east-1"
            [integrations.portal.cross_partition.gov]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_arn = "arn:aws-us-gov:iam::222222222222:role/Audit"
            audience = "omnifob"
            region = "us-gov-east-1"
            [integrations.portal.cross_partition.cn]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_arn = "arn:aws-cn:iam::333333333333:role/Audit"
            audience = "omnifob"
            region = "cn-northwest-1"
            [integrations.portal.cross_partition.eusc]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_arn = "arn:aws-eusc:iam::444444444444:role/Audit"
            audience = "omnifob"
            region = "eusc-de-east-1"
            "#,
        )
        .unwrap();
        let integration = config.integration("portal").unwrap();
        let Integration::AwsSso(c) = integration else {
            unreachable!()
        };
        let endpoints = |label: &str, options: &ConsoleOptions, exported: bool| {
            let target = Target::AwsCrossPartition {
                label: label.into(),
                account_id: c.cross_partition[label].account_id().into(),
            };
            let mut creds = Credentials::default();
            if exported {
                creds
                    .env
                    .insert("AWS_REGION".into(), c.cross_partition[label].region.clone());
            }
            let request = cross_partition_console_request(
                "portal",
                integration,
                c,
                label,
                &target,
                &creds,
                options,
                None,
            )
            .unwrap();
            aws::console::console_endpoints(&request).unwrap()
        };
        let none = ConsoleOptions::default();
        for exported in [true, false] {
            assert_eq!(
                endpoints("gov", &none, exported),
                (
                    "https://us-gov-east-1.signin.amazonaws-us-gov.com/federation".to_string(),
                    "https://us-gov-east-1.console.amazonaws-us-gov.com/console/home?region=us-gov-east-1"
                        .to_string()
                ),
            );
            assert_eq!(
                endpoints("cn", &none, exported),
                (
                    "https://cn-northwest-1.signin.amazonaws.cn/federation".to_string(),
                    "https://cn-northwest-1.console.amazonaws.cn/console/home?region=cn-northwest-1"
                        .to_string()
                ),
            );
            assert_eq!(
                endpoints("eusc", &none, exported),
                (
                    "https://eusc-de-east-1.signin.amazonaws-eusc.eu/federation".to_string(),
                    "https://eusc-de-east-1.console.amazonaws-eusc.eu/console/home?region=eusc-de-east-1"
                        .to_string()
                ),
            );
        }
        // --region picks another Region of the destination partition.
        let west = ConsoleOptions {
            region: Some("us-gov-west-1".into()),
            service: Some("s3".into()),
            ..Default::default()
        };
        let (signin, destination) = endpoints("gov", &west, true);
        assert_eq!(signin, "https://signin.amazonaws-us-gov.com/federation");
        assert_eq!(
            destination,
            "https://console.amazonaws-us-gov.com/s3/home?region=us-gov-west-1"
        );
    }

    #[test]
    fn console_options_follow_what_the_federation_endpoint_accepts() {
        let config = Config::parse(
            r#"
            [integrations.portal]
            type = "aws-sso"
            start_url = "https://acme.awsapps.com/start"
            sso_region = "eu-west-1"
            console_duration = "4h"
            [integrations.portal.chained.ops]
            via_account_id = "111111111111"
            via_role = "Admin"
            role_name = "Ops"
            accounts = ["222222222222"]

            [integrations.user]
            type = "aws-iam"
            [integrations.user.roles.prod]
            role_arn = "arn:aws:iam::333333333333:role/Admin"
            console_duration = "2h"
            [integrations.user.roles.plain]
            role_arn = "arn:aws:iam::333333333333:role/Plain"

            [integrations.cf]
            type = "cloudflare"
            sign_in = "token"
            account_id = "abc"
            "#,
        )
        .unwrap();
        let sso_role = Profile::new(
            "portal",
            "a",
            "Admin",
            Target::Aws {
                account_id: "111111111111".into(),
                account_name: "a".into(),
                role_name: "Admin".into(),
            },
        );
        let chained = Profile::new(
            "portal",
            "ops",
            "Ops",
            Target::AwsChained {
                label: "ops".into(),
                account_id: "222222222222".into(),
            },
        );
        let session = Profile::new(
            "user",
            "333333333333",
            "session",
            Target::AwsIamSession {
                account_id: "333333333333".into(),
            },
        );
        let iam_role = |label: &str| {
            Profile::new(
                "user",
                label,
                "Admin",
                Target::AwsIamRole {
                    label: label.into(),
                    account_id: "222222222222".into(),
                },
            )
        };
        let cloudflare = Profile::new(
            "cf",
            "abc",
            "default",
            Target::Cloudflare {
                account_id: "abc".into(),
                account_name: "abc".into(),
                template: "default".into(),
            },
        );
        let hours = jiff::SignedDuration::from_hours;
        let with = |duration: Option<i64>| ConsoleOptions {
            duration: duration.map(hours),
            ..Default::default()
        };
        let duration = |profile: &Profile, options: &ConsoleOptions| {
            let integration = config.integration(&profile.integration).unwrap();
            console_session_duration(integration, profile, options)
        };

        // The flag overrides the configured length; unset, there is none.
        assert_eq!(duration(&sso_role, &with(None)).unwrap(), Some(hours(4)));
        assert_eq!(duration(&sso_role, &with(Some(8))).unwrap(), Some(hours(8)));
        assert_eq!(
            duration(&iam_role("prod"), &with(None)).unwrap(),
            Some(hours(2))
        );
        assert_eq!(duration(&iam_role("plain"), &with(None)).unwrap(), None);
        assert_eq!(
            duration(&iam_role("plain"), &with(Some(1))).unwrap(),
            Some(hours(1))
        );
        // The integration's length is not sent for its chained roles.
        assert_eq!(duration(&chained, &with(None)).unwrap(), None);
        assert_eq!(duration(&session, &with(None)).unwrap(), None);

        // Role chaining and GetFederationToken refuse SessionDuration.
        let error = check_console_options(&config, &chained, &with(Some(1))).unwrap_err();
        assert!(error.to_string().contains("role chaining"), "{error}");
        let error = check_console_options(&config, &session, &with(Some(1))).unwrap_err();
        assert!(error.to_string().contains("GetFederationToken"), "{error}");
        let error = check_console_options(&config, &sso_role, &with(Some(13))).unwrap_err();
        assert!(error.to_string().contains("12 hours"), "{error}");

        // The Region must be in the profile's partition, the service a path.
        let region = |r: &str| ConsoleOptions {
            region: Some(r.into()),
            service: Some("ec2".into()),
            ..Default::default()
        };
        assert!(check_console_options(&config, &chained, &region("eu-west-1")).is_ok());
        let error = check_console_options(&config, &session, &region("us-gov-west-1")).unwrap_err();
        assert!(error.to_string().contains("not aws"), "{error}");
        let service = ConsoleOptions {
            service: Some("ec2?x=1".into()),
            ..Default::default()
        };
        assert!(check_console_options(&config, &sso_role, &service).is_err());

        // Other providers take none of them.
        assert!(check_console_options(&config, &cloudflare, &ConsoleOptions::default()).is_ok());
        let error = check_console_options(&config, &cloudflare, &region("eu-west-1")).unwrap_err();
        assert!(error.to_string().contains("only to AWS"), "{error}");
        assert!(!console_needs_credentials(&config, &cloudflare));
        assert!(!console_needs_credentials(&config, &session));
        assert!(console_needs_credentials(&config, &chained));
        assert!(console_needs_credentials(&config, &iam_role("prod")));
    }
}
