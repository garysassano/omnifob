//! AWS STS, shared by every AWS integration: clients, `AssumeRole`,
//! `GetCallerIdentity`, and STS credentials as the variables AWS tools read.

use std::collections::BTreeMap;

use anyhow::{Context, anyhow};
use aws_sdk_sts::error::ProvideErrorMetadata;
use jiff::{SignedDuration, Timestamp};

use crate::Credentials;

/// The variable the AWS CLI and SDKs read for STS's endpoint, a VPC
/// endpoint without private DNS for example.
pub(crate) const STS_ENDPOINT_VARIABLE: &str = "AWS_ENDPOINT_URL_STS";

/// An STS error code without the `Exception` suffix that some codes carry
/// on the wire and in the SDK model and others do not.
pub(crate) fn sts_code(code: Option<&str>) -> Option<&str> {
    code.map(|c| c.strip_suffix("Exception").unwrap_or(c))
}

/// `duration` in whole seconds, as STS takes `DurationSeconds`. A fraction
/// of a second rounds up, so a length checked against a minimum never falls
/// below it.
pub(crate) fn whole_seconds(duration: SignedDuration) -> anyhow::Result<i32> {
    let secs = duration.as_secs() + i64::from(duration.subsec_nanos() > 0);
    Ok(secs.try_into()?)
}

/// The shortest session STS hands out.
pub(crate) const SESSION_MIN: SignedDuration = SignedDuration::from_mins(15);

/// AWS caps sessions of roles assumed with role credentials at one hour.
pub(crate) const CHAINED_MAX: SignedDuration = SignedDuration::from_hours(1);

/// The longest role session AWS allows, when the role's maximum session
/// duration allows it.
pub(crate) const ROLE_MAX: SignedDuration = SignedDuration::from_hours(12);

/// An STS `AssumeRole` call.
pub(crate) struct RoleRequest<'a> {
    pub role_arn: &'a str,
    pub session_name: Option<&'a str>,
    pub source_identity: Option<&'a str>,
    pub external_id: Option<&'a str>,
    /// The MFA device whose code the role's trust policy requires.
    pub mfa_serial: Option<&'a str>,
    pub duration: SignedDuration,
    /// The profile, named when asking for an MFA code.
    pub profile_id: &'a str,
}

/// An STS client authenticated with `creds`, temporary (with a session token)
/// or an IAM user's access key (without).
pub(crate) fn sts_client(creds: &Credentials, region: &str) -> anyhow::Result<aws_sdk_sts::Client> {
    let get = |k: &str| {
        creds
            .env
            .get(k)
            .cloned()
            .with_context(|| format!("{k} missing from the credentials"))
    };
    let provider = aws_sdk_sts::config::Credentials::new(
        get("AWS_ACCESS_KEY_ID")?,
        get("AWS_SECRET_ACCESS_KEY")?,
        creds.env.get("AWS_SESSION_TOKEN").cloned(),
        None,
        "omnifob",
    );
    let config = aws_sdk_sts::Config::builder()
        .region(aws_sdk_sts::config::Region::new(region.to_string()))
        .credentials_provider(provider)
        .behavior_version(super::behavior_version());
    let config = super::aws_endpoint!(config, STS_ENDPOINT_VARIABLE);
    Ok(aws_sdk_sts::Client::from_conf(config.build()))
}

/// An STS client with no credentials provider, for calls that carry their
/// own proof of identity (`AssumeRoleWithWebIdentity`), so the request is
/// not signed and no AWS credentials leave this machine with it.
pub(crate) fn unsigned_sts_client(region: &str) -> aws_sdk_sts::Client {
    let config = aws_sdk_sts::Config::builder()
        .region(aws_sdk_sts::config::Region::new(region.to_string()))
        .behavior_version(super::behavior_version());
    let config = super::aws_endpoint!(config, STS_ENDPOINT_VARIABLE);
    aws_sdk_sts::Client::from_conf(config.build())
}

/// Whom credentials act as, from STS `GetCallerIdentity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    /// The ARN, `unknown` if STS sent none.
    pub arn: String,
    /// The account the credentials belong to, as STS states it.
    pub account: Option<String>,
}

/// Whom these credentials act as, from STS GetCallerIdentity.
pub async fn caller_identity(creds: &Credentials, region: &str) -> anyhow::Result<CallerIdentity> {
    let identity = sts_client(creds, region)?
        .get_caller_identity()
        .send()
        .await
        .map_err(|e| super::call_failed(&e, super::describe_error(&e)))?;
    Ok(CallerIdentity {
        arn: identity.arn().unwrap_or("unknown").to_string(),
        account: identity
            .account()
            .filter(|a| !a.is_empty())
            .map(str::to_string),
    })
}

/// STS refused the credentials a call was signed with, as expired
/// (`ExpiredToken`) or unknown (`InvalidClientTokenId`, a revoked session):
/// new ones may work where retrying these cannot.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct CredentialsRejected(pub String);

pub(crate) async fn assume_role(
    source: &Credentials,
    request: &RoleRequest<'_>,
    sts_region: &str,
    export_region: Option<&str>,
) -> anyhow::Result<Credentials> {
    let sts = sts_client(source, sts_region)?;
    let duration_seconds = whole_seconds(request.duration)?;
    let mut call = sts
        .assume_role()
        .role_arn(request.role_arn)
        .role_session_name(
            request
                .session_name
                .unwrap_or(super::default_session_name()),
        )
        .set_source_identity(request.source_identity.map(str::to_string))
        .set_external_id(request.external_id.map(str::to_string))
        .duration_seconds(duration_seconds);
    if let Some(serial) = request.mfa_serial {
        call = call
            .serial_number(serial)
            .token_code(crate::prompt::mfa_code(serial, request.profile_id)?);
    }
    let assumed = call.send().await.map_err(|e| {
        let detail = super::describe_error(&e);
        let message = format!("assuming {}: {detail}", request.role_arn);
        if matches!(
            sts_code(e.code()),
            Some("ExpiredToken" | "InvalidClientTokenId")
        ) {
            anyhow::Error::new(CredentialsRejected(message))
        } else if sts_code(e.code()) == Some("ValidationError")
            && e.message().is_some_and(|m| m.contains("DurationSeconds"))
        {
            anyhow!(
                "{} does not allow sessions of {duration_seconds} seconds: lower its \
                 `duration` (or --ttl), or ask an administrator to raise the role's \
                 MaxSessionDuration ({detail})",
                request.role_arn
            )
        } else {
            super::call_failed(&e, message)
        }
    })?;
    from_sts(
        assumed.credentials().context("no credentials returned")?,
        export_region,
    )
}

/// A scoped-down copy of temporary credentials (STS `GetScopedCredentials`):
/// the same principal and session, so CloudTrail and policies see the caller
/// they always did, with optional `duration` and/or IAM scope-down `policy`
/// and `description` logged. Fails rather than handing out unscoped
/// credentials, naming `sts:GetScopedCredentials` when STS refuses it.
pub(crate) async fn scoped_credentials(
    creds: &Credentials,
    sts_region: &str,
    duration: Option<SignedDuration>,
    policy: Option<&str>,
    description: &str,
) -> anyhow::Result<Credentials> {
    let duration_seconds = duration.map(whole_seconds).transpose()?;
    let description = match policy {
        Some(policy) => format!(
            "{description} sha256:{}",
            crate::config::aws_policy_short_digest(policy)
        ),
        None => description.to_string(),
    };
    let scoped = sts_client(creds, sts_region)?
        .get_scoped_credentials()
        .set_duration_seconds(duration_seconds)
        .set_policy(policy.map(str::to_string))
        .scoped_session_description(description)
        .send()
        .await
        .map_err(|e| {
            let detail = super::describe_error(&e);
            match sts_code(e.code()) {
                Some("ExpiredToken" | "InvalidClientTokenId" | "InvalidSubjectCredentials") => {
                    anyhow::Error::new(CredentialsRejected(format!(
                        "scoping the credentials with GetScopedCredentials: {detail}"
                    )))
                }
                Some("AccessDenied")
                    if e.message().is_some_and(|m| {
                        m.to_ascii_lowercase().contains("maximum number of scope")
                    }) =>
                {
                    anyhow!(
                        "STS allows at most three scope-down policy layers per session; reduce \
                         the number of layered scope policies ({detail})"
                    )
                }
                Some("AccessDenied") if duration_seconds.is_some() => anyhow!(
                    "scoping the credentials needs sts:GetScopedCredentials, which the role may \
                     not call, or an SCP may cap the lifetime asked for (`sts:DurationSeconds`; \
                     {} s here); allow it or ask for less, or remove the scope policy / \
                     `[agent] max_ttl` ({detail})",
                    duration_seconds.unwrap_or_default()
                ),
                Some("AccessDenied") => anyhow!(
                    "scoping the credentials needs sts:GetScopedCredentials, which the role may \
                     not call; allow it, or remove the scope policy / `[agent] max_ttl` ({detail})"
                ),
                Some("PackedPolicyTooLarge") => anyhow!(
                    "STS refused the scope-down policy because the packed policy is too large \
                     (shortening statement names or splitting fewer actions may fit) ({detail})"
                ),
                Some("MalformedPolicyDocument") => anyhow!(
                    "STS rejected the scope-down policy as malformed: check the IAM policy JSON \
                     ({detail})"
                ),
                _ => super::call_failed(
                    &e,
                    format!("scoping the credentials with GetScopedCredentials: {detail}"),
                ),
            }
        })?;
    let region = creds.env.get("AWS_REGION").map(String::as_str);
    let mut out = from_sts(
        scoped.credentials().context("no credentials returned")?,
        region,
    )?;
    // Everything else the profile exports (its account, Region) stays.
    for (name, value) in &creds.env {
        out.env.entry(name.clone()).or_insert_with(|| value.clone());
    }
    out.issued_at = Some(Timestamp::now());
    Ok(out)
}

/// Temporary credentials from STS as the variables AWS tools read.
pub(crate) fn from_sts(
    creds: &aws_sdk_sts::types::Credentials,
    export_region: Option<&str>,
) -> anyhow::Result<Credentials> {
    let expires_at = Timestamp::from_second(creds.expiration().secs())?;
    let mut env = BTreeMap::new();
    let mut put = |k: &str, v: &str| {
        env.insert(k.to_string(), v.to_string());
    };
    put("AWS_ACCESS_KEY_ID", creds.access_key_id());
    put("AWS_SECRET_ACCESS_KEY", creds.secret_access_key());
    put("AWS_SESSION_TOKEN", creds.session_token());
    put("AWS_CREDENTIAL_EXPIRATION", &expires_at.to_string());
    if let Some(region) = export_region {
        put("AWS_REGION", region);
        put("AWS_DEFAULT_REGION", region);
    }
    Ok(Credentials {
        env,
        expires_at: Some(expires_at),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_lengths_round_up_to_whole_seconds() {
        let d = |s: i64, n: i32| SignedDuration::new(s, n);
        assert_eq!(whole_seconds(d(900, 0)).unwrap(), 900);
        assert_eq!(whole_seconds(d(900, 1)).unwrap(), 901);
        assert_eq!(whole_seconds(d(43_199, 500_000_000)).unwrap(), 43_200);
        assert!(whole_seconds(SignedDuration::from_secs(i64::from(i32::MAX) + 1)).is_err());
    }
}
