//! An IAM user's access key (`type = "aws-iam"`), handled the way aws-vault
//! handles it.
//!
//! The key lives in the keychain and is never handed out. Profiles get
//! temporary credentials instead: the user's session from STS
//! `GetSessionToken`, with an MFA code when `mfa_serial` is set, and roles
//! assumed with that session. One MFA code therefore covers every role until
//! the session ends, but STS counts a role assumed with session credentials
//! as role chaining, so those roles last at most an hour. A role with
//! `no_session` is assumed with the access key itself instead, as aws-vault's
//! `--no-session` does: up to twelve hours, with an MFA code for each new
//! session of that role.

use anyhow::{Context, anyhow};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use super::console::{self, ConsoleRequest};
use super::partition::Partition;
use super::sts::{self, RoleRequest, SESSION_MIN};
use crate::config::AwsIamConfig;
use crate::providers::sign_in;
use crate::{Credentials, Error, Profile, Result, Target, store};

/// STS when no region is configured.
const DEFAULT_STS_REGION: &str = "us-east-1";

/// The user's session unless `session_duration` says otherwise.
const DEFAULT_SESSION: SignedDuration = SignedDuration::from_hours(8);

/// A role's session unless its `duration` says otherwise.
const DEFAULT_ROLE_SESSION: SignedDuration = SignedDuration::from_hours(1);

#[derive(Serialize, Deserialize)]
struct AccessKey {
    access_key_id: String,
    secret_access_key: String,
    /// The account the key belongs to, from STS when it was stored. A key
    /// stored without it (before 0.30) reads as from an older release.
    account_id: String,
}

fn key_key(integration: &str) -> String {
    format!("aws-iam/{integration}/key")
}

fn session_key(integration: &str) -> String {
    format!("aws-iam/{integration}/session")
}

/// Every keychain key an integration uses, for renaming it.
pub fn keys(integration: &str) -> Vec<String> {
    vec![key_key(integration), session_key(integration)]
}

pub(crate) fn sts_region(config: &AwsIamConfig) -> &str {
    config.region.as_deref().unwrap_or(DEFAULT_STS_REGION)
}

fn key_credentials(key: &AccessKey) -> Credentials {
    let mut creds = Credentials::default();
    creds
        .env
        .insert("AWS_ACCESS_KEY_ID".into(), key.access_key_id.clone());
    creds.env.insert(
        "AWS_SECRET_ACCESS_KEY".into(),
        key.secret_access_key.clone(),
    );
    creds
}

fn stored_key(integration: &str) -> Result<AccessKey> {
    store::get::<AccessKey>(&key_key(integration))?.ok_or_else(|| Error::not_signed_in(integration))
}

/// Checks the access key with STS `GetCallerIdentity` and stores it; returns
/// the user's ARN.
pub async fn login(
    integration: &str,
    config: &AwsIamConfig,
    access_key_id: &str,
    secret_access_key: &str,
) -> anyhow::Result<String> {
    let mut key = AccessKey {
        access_key_id: access_key_id.trim().to_string(),
        secret_access_key: secret_access_key.trim().to_string(),
        account_id: String::new(),
    };
    if !key.access_key_id.starts_with("AKIA") {
        anyhow::bail!(
            "an IAM user's access key ID starts with AKIA; temporary keys (ASIA) cannot be stored"
        );
    }
    let identity = sts::caller_identity(&key_credentials(&key), sts_region(config))
        .await
        .context("checking the access key")?;
    key.account_id = identity
        .account
        .with_context(|| format!("STS named no account for {}", identity.arn))?;
    let arn = identity.arn;
    // Under the session's lock, so a session being started with the
    // earlier key is not stored after this one is gone.
    let _lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await?;
    crate::cache::replacing_sign_in(integration, || {
        store::set(&key_key(integration), &key)?;
        // A session from an earlier key must not outlive it.
        store::delete(&session_key(integration))
    })?;
    Ok(arn)
}

pub fn logout(integration: &str) -> anyhow::Result<bool> {
    let session = store::delete(&session_key(integration))?;
    Ok(store::delete(&key_key(integration))? || session)
}

/// The account the stored key belongs to; `None` when no key is stored.
pub(crate) fn account_id(integration: &str) -> anyhow::Result<Option<String>> {
    Ok(store::get::<AccessKey>(&key_key(integration))?.map(|key| key.account_id))
}

pub fn has_key(integration: &str) -> anyhow::Result<bool> {
    Ok(store::get::<AccessKey>(&key_key(integration))?.is_some())
}

pub(crate) fn sign_in_state(integration: &str) -> anyhow::Result<crate::providers::SignIn> {
    Ok(match store::read::<AccessKey>(&key_key(integration))? {
        store::Read::Present(_) => crate::providers::SignIn::Token,
        store::Read::Absent => {
            crate::providers::SignIn::SignedOut(crate::providers::SignedOutReason::NotSignedIn)
        }
        store::Read::Unreadable => {
            crate::providers::SignIn::SignedOut(crate::providers::SignedOutReason::OlderRelease)
        }
    })
}

/// Checks that the stored key works; says whom it belongs to.
pub async fn check(integration: &str, config: &AwsIamConfig) -> Result<String> {
    let key = stored_key(integration)?;
    let identity = sts::caller_identity(&key_credentials(&key), sts_region(config)).await?;
    Ok(format!("access key valid for {}", identity.arn))
}

/// The user's session profile and one profile per configured role.
pub async fn discover(integration: &str, config: &AwsIamConfig) -> Result<Vec<Profile>> {
    let key = stored_key(integration)?;
    let identity = sts::caller_identity(&key_credentials(&key), sts_region(config)).await?;
    let account_id = identity
        .account
        .with_context(|| format!("STS named no account for {}", identity.arn))?;
    let account = config.account.clone().unwrap_or_else(|| account_id.clone());
    let mut profiles = vec![Profile::new(
        integration,
        &account,
        "session",
        Target::AwsIamSession { account_id },
    )];
    for (label, role) in &config.roles {
        let profile = Profile::new(
            integration,
            label,
            role.role_name(),
            Target::AwsIamRole {
                label: label.clone(),
                account_id: role.account_id().to_string(),
            },
        );
        // The config check catches this when `account` is set; without it
        // the session's id holds the account ID, known only now.
        if profile.id == profiles[0].id {
            return Err(anyhow!(
                "the role '{label}' of '{integration}' would be {}, the user's session profile; \
                 give it another label in [integrations.{integration}.roles]",
                profile.id
            )
            .into());
        }
        profiles.push(profile);
    }
    Ok(profiles)
}

/// Re-evaluates configured roles offline against the cached session profile.
pub(crate) fn discover_offline(
    integration: &str,
    config: &AwsIamConfig,
    cached: &[Profile],
) -> anyhow::Result<(Vec<Profile>, bool)> {
    let Some(account_id) = cached.iter().find_map(|p| match &p.target {
        Target::AwsIamSession { account_id } => Some(account_id.clone()),
        _ => None,
    }) else {
        return Ok((Vec::new(), true));
    };
    let account = config.account.clone().unwrap_or_else(|| account_id.clone());
    let mut profiles = vec![Profile::new(
        integration,
        &account,
        "session",
        Target::AwsIamSession { account_id },
    )];
    for (label, role) in &config.roles {
        let profile = Profile::new(
            integration,
            label,
            role.role_name(),
            Target::AwsIamRole {
                label: label.clone(),
                account_id: role.account_id().to_string(),
            },
        );
        if profile.id == profiles[0].id {
            anyhow::bail!(
                "the role '{label}' of '{integration}' would be {}, the user's session profile; \
                 give it another label in [integrations.{integration}.roles]",
                profile.id
            );
        }
        profiles.push(profile);
    }
    Ok((profiles, false))
}

/// The user's session: from the keychain while it lasts, else a new one from
/// `GetSessionToken`, asking for an MFA code when `mfa_serial` is set. `ttl`
/// asks for a new session of that length, which is not kept.
///
/// A new session is started under a lock shared by every omnifob process, so
/// parallel commands ask for one MFA code, not one each.
pub async fn session_credentials(
    integration: &str,
    config: &AwsIamConfig,
    profile_id: &str,
    ttl: Option<SignedDuration>,
    renew: bool,
) -> Result<Credentials> {
    // `renew` (`--no-cache`, `fob renew`) starts a new session, as it gets
    // new credentials for every other profile.
    let reuse = ttl.is_none() && !renew;
    let request = crate::providers::request::iam_session(integration, config)?;
    if reuse && let Some(session) = request.cached(&session_key(integration)) {
        return Ok(session);
    }
    let lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await;
    if reuse && let Some(session) = request.cached(&session_key(integration)) {
        return Ok(session);
    }
    let _lock = lock?;

    let duration = ttl.or(config.session_duration).unwrap_or(DEFAULT_SESSION);
    if !(SESSION_MIN..=SignedDuration::from_hours(36)).contains(&duration) {
        return Err(anyhow!("an IAM user's session lasts 15 minutes to 36 hours").into());
    }
    // A `ttl` session is for this call only: kept, it would become the
    // session every role is assumed with until it ends.
    let binding = match ttl {
        None => Some(request.bind().await?),
        Some(_) => None,
    };
    let key = stored_key(integration)?;
    let mut call = sts::sts_client(&key_credentials(&key), sts_region(config))?
        .get_session_token()
        .duration_seconds(sts::whole_seconds(duration)?);
    if let Some(serial) = &config.mfa_serial {
        call = call
            .serial_number(serial)
            .token_code(crate::prompt::mfa_code(serial, profile_id)?);
    }
    let response = call
        .send()
        .await
        .map_err(|e| super::call_failed(&e, super::describe_error(&e)))
        .context("starting a session with the access key")?;
    let session = sts::from_sts(
        response.credentials().context("no credentials returned")?,
        config.region.as_deref(),
    )?;
    let session = Credentials {
        issued_at: Some(Timestamp::now()),
        ..session
    };
    if let Some(binding) = binding {
        crate::cache::keep(&session_key(integration), &binding, &session)?;
    }
    Ok(session)
}

/// Forgets the user's kept session, so the next command starts a new one.
pub async fn forget_session(integration: &str) -> anyhow::Result<()> {
    // Not while one is being started, which would be kept afterwards.
    let _lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await?;
    store::delete(&session_key(integration)).map(drop)
}

/// A role assumed with the user's session. `ttl` overrides the role's
/// `duration`.
pub async fn role_credentials(
    integration: &str,
    config: &AwsIamConfig,
    label: &str,
    profile_id: &str,
    ttl: Option<SignedDuration>,
) -> Result<Credentials> {
    let role = config.roles.get(label).with_context(|| {
        format!("no role '{label}' in integration '{integration}'; run `fob sync`")
    })?;
    let duration = ttl.or(role.duration).unwrap_or(DEFAULT_ROLE_SESSION);
    let region = role.region.as_deref().or(config.region.as_deref());
    if role.no_session {
        if !(SESSION_MIN..=sts::ROLE_MAX).contains(&duration) {
            return Err(
                anyhow!("a role assumed with the access key lasts 15 minutes to 12 hours").into(),
            );
        }
        // The key signs AssumeRole itself, so the role's session carries
        // MFA only through this request's code.
        let key = stored_key(integration)?;
        let request = RoleRequest {
            role_arn: &role.role_arn,
            session_name: role
                .session_name
                .as_deref()
                .or(config.session_name.as_deref()),
            source_identity: role.source_identity.as_deref(),
            external_id: role.external_id.as_deref(),
            mfa_serial: config.mfa_serial.as_deref(),
            duration,
            profile_id,
        };
        return Ok(
            sts::assume_role(&key_credentials(&key), &request, sts_region(config), region).await?,
        );
    }
    // STS counts a role assumed with the user's session as role chaining.
    if !(SESSION_MIN..=SignedDuration::from_hours(1)).contains(&duration) {
        return Err(anyhow!(
            "an IAM user's role session lasts 15 minutes to 1 hour; set no_session = true on the role for up to 12 hours"
        )
        .into());
    }
    // The role's credentials outlive the session they came from (tried
    // live), so the duration is not shortened to what is left of it.
    let cached = crate::providers::request::iam_session(integration, config)?
        .cached(&session_key(integration))
        .is_some();
    let session = session_credentials(integration, config, profile_id, None, false).await?;
    let request = RoleRequest {
        role_arn: &role.role_arn,
        session_name: role
            .session_name
            .as_deref()
            .or(config.session_name.as_deref()),
        source_identity: role.source_identity.as_deref(),
        external_id: role.external_id.as_deref(),
        // The session already carries the MFA.
        mfa_serial: None,
        duration,
        profile_id,
    };
    match sts::assume_role(&session, &request, sts_region(config), region).await {
        // A kept session that STS no longer takes (revoked, or the clock
        // was off): start a new one once, which may ask for an MFA code.
        Err(e) if cached && e.downcast_ref::<sts::CredentialsRejected>().is_some() => {
            tracing::debug!("starting a new session: STS refused the kept one: {e:#}");
            forget_session_if_current(integration, &session).await?;
            let session = session_credentials(integration, config, profile_id, None, false).await?;
            Ok(sts::assume_role(&session, &request, sts_region(config), region).await?)
        }
        result => Ok(result?),
    }
}

/// Forgets the kept session if it is still `session`, under the lock that
/// starting one takes, so a session another process just started stays.
async fn forget_session_if_current(integration: &str, session: &Credentials) -> Result<()> {
    let _lock = sign_in::lock(integration, sign_in::FOR_A_PERSON).await?;
    let kept = store::get::<crate::cache::Entry>(&session_key(integration))
        .ok()
        .flatten()
        .map(|entry| entry.credentials);
    let token = |c: &Credentials| c.env.get("AWS_SESSION_TOKEN").cloned();
    if kept.is_some_and(|kept| token(&kept) == token(session)) {
        store::delete(&session_key(integration))?;
    }
    Ok(())
}

/// The `Name` of a federated console session: the IAM user's name, so
/// CloudTrail shows who signed in, cut to the 32 characters
/// `GetFederationToken` takes. User names and `Name` allow the same
/// characters; a name shorter than `Name`'s two is padded with `-fob`.
fn federation_name(user_arn: &str) -> String {
    // `user/<path>/<name>`, or `root` for the account's root user, whose
    // ARN ends `:root` and has no `/`.
    let user = user_arn.rsplit(['/', ':']).next().unwrap_or_default();
    let mut name: String = user.chars().take(32).collect();
    if name.chars().count() < 2 {
        name.push_str("-fob");
    }
    name
}

/// A console sign-in URL for the user. Session credentials cannot sign in to
/// the console, so this asks STS `GetFederationToken` with the access key for
/// a federated session limited to the user's own permissions, as aws-vault
/// does. A user whose policies require MFA cannot sign in this way: use a
/// role instead. `partition` is the user's, from the STS Region; the console
/// opens `service` in `region` when given.
///
/// The federated session is always new and lasts `session_duration`, which
/// is also how long the console session lasts: the federation endpoint
/// refuses `SessionDuration` for `GetFederationToken` credentials.
pub async fn console_url(
    integration: &str,
    config: &AwsIamConfig,
    partition: Partition,
    region: Option<&str>,
    service: Option<&str>,
) -> Result<String> {
    let key = stored_key(integration)?;
    let user = sts::caller_identity(&key_credentials(&key), sts_region(config)).await?;
    let duration = config
        .session_duration
        .unwrap_or(DEFAULT_SESSION)
        .min(SignedDuration::from_hours(36));
    // Federated sessions get the intersection of this policy and the user's.
    let allow_all =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
    let response = sts::sts_client(&key_credentials(&key), sts_region(config))?
        .get_federation_token()
        .name(federation_name(&user.arn))
        .policy(allow_all)
        .duration_seconds(sts::whole_seconds(duration)?)
        .send()
        .await
        .map_err(|e| super::call_failed(&e, super::describe_error(&e)))
        .context("getting a federated session for the console")?;
    let creds = sts::from_sts(
        response.credentials().context("no credentials returned")?,
        None,
    )?;
    let request = ConsoleRequest {
        partition,
        home_region: Some(sts_region(config)),
        region,
        service,
        session_duration: None,
    };
    Ok(console::console_url(&creds, &request).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federated_sessions_are_named_after_the_user() {
        assert_eq!(federation_name("arn:aws:iam::123456789012:user/me"), "me");
        assert_eq!(
            federation_name("arn:aws:iam::123456789012:user/team/jane.doe@example.com"),
            "jane.doe@example.com"
        );
        let long = format!("arn:aws:iam::123456789012:user/{}", "a".repeat(64));
        assert_eq!(federation_name(&long), "a".repeat(32));
        assert_eq!(federation_name("arn:aws:iam::123456789012:user/x"), "x-fob");
        assert_eq!(federation_name("arn:aws:iam::123456789012:root"), "root");
    }
}
