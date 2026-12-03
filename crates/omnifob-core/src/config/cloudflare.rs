//! The keys of the `cloudflare` integration and its templates.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::Deserialize;

use super::{check_name, check_not_blank, duration, opt_duration};

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// `sign_in = "token"`: Cloudflare account ID for an account-owned
    /// bootstrap token. Omit it for a user-owned bootstrap token, which
    /// discovers every account you belong to (and can be filtered with
    /// `accounts`). Mutually exclusive with `accounts`.
    #[serde(default)]
    pub account_id: Option<String>,
    /// `sign_in = "token"`: display name for `account_id`; defaults to the ID.
    #[serde(default)]
    pub account_name: Option<String>,
    /// Restrict discovered accounts to these Cloudflare account IDs. Mutually
    /// exclusive with `account_id`.
    #[serde(default)]
    pub accounts: Option<Vec<String>>,
    /// Lifetime of minted tokens unless a template overrides it.
    #[serde(default = "default_cloudflare_ttl", with = "duration")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub ttl: SignedDuration,
    /// Extra templates, added to (or replacing) the built-in ones.
    #[serde(default)]
    pub templates: BTreeMap<String, CloudflareTemplate>,
    /// Addresses minted tokens may be used from, unless a template sets its
    /// own: IPs or CIDR ranges, or "current" for this machine's public
    /// addresses at minting time. Empty means anywhere.
    #[serde(default)]
    pub ips: Vec<String>,
    /// Sign-in session length. When set, `fob login` makes the new bootstrap
    /// token expire after this long, so it works like an SSO session: a
    /// stolen copy stops working, and a new one needs the dashboard sign-in.
    #[serde(default, with = "opt_duration")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub session: Option<SignedDuration>,
    /// `sign_in = "oauth"`: the OAuth client to sign in with.
    #[serde(default)]
    pub client_id: Option<String>,
    /// How omnifob signs in: `oauth` (the default), in the browser through
    /// your OAuth client, or `token`, with a bootstrap API token you create.
    #[serde(default)]
    pub sign_in: CloudflareSignIn,
    /// The browser in `[browsers]` that this integration's sign-ins and
    /// consoles open in; by default the system's.
    #[serde(default)]
    pub browser: Option<String>,
}

/// How a Cloudflare integration signs in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum CloudflareSignIn {
    /// The browser, through an OAuth client, as wrangler signs in. Tokens
    /// are minted as account-owned tokens in each account approved on the
    /// consent page.
    #[default]
    Oauth,
    /// A bootstrap API token made in the dashboard.
    Token,
}

impl CloudflareConfig {
    /// Whether this integration signs in through the browser (OAuth).
    pub fn uses_oauth(&self) -> bool {
        self.sign_in == CloudflareSignIn::Oauth
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        if self.uses_oauth()
            && self
                .client_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
        {
            return Err(
                "client_id is required: register an OAuth client for omnifob in the dashboard \
                 (Manage Account > OAuth clients) and put its ID here"
                    .to_string(),
            );
        }
        if self.account_name.is_some() && self.account_id.is_none() {
            return Err("account_name requires account_id".to_string());
        }
        check_not_blank("account_name", self.account_name.as_deref())?;
        if self.account_id.is_some() && self.accounts.is_some() {
            return Err("set either account_id or accounts, not both".to_string());
        }
        if let Some(id) = self.account_id.as_deref() {
            if id.trim().is_empty() {
                return Err("account_id must not be empty".to_string());
            }
            // It becomes part of API paths (`/accounts/<id>/tokens`).
            if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(format!(
                    "account_id '{id}' must be a Cloudflare account ID: letters and digits only"
                ));
            }
        }
        if let Some(accounts) = &self.accounts {
            if accounts.is_empty() {
                return Err(
                    "accounts must list at least one Cloudflare account ID; omit it to keep every account"
                        .to_string(),
                );
            }
            for id in accounts {
                if id.trim().is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Err(format!(
                        "accounts '{id}' must be a Cloudflare account ID: letters and digits only"
                    ));
                }
            }
        }
        check_cloudflare_ttl("ttl", self.ttl)?;
        // The session is how long the bootstrap token lasts, and a token
        // minted with it never outlives it.
        if let Some(session) = self.session
            && session <= crate::credentials::EXPIRY_MARGIN
        {
            return Err(format!(
                "session must be longer than {:#}, the shortest a minted token may last",
                crate::credentials::EXPIRY_MARGIN
            ));
        }
        check_ips("ips", &self.ips)?;
        for (name, template) in &self.templates {
            check_name("template name", name).map_err(|e| format!("templates: {e}"))?;
            template
                .validate()
                .map_err(|e| format!("templates.{name}.{e}"))?;
            if self.uses_oauth() {
                for permission in template.permissions.iter().chain(&template.optional) {
                    if permission.eq_ignore_ascii_case("User Details Read") {
                        continue;
                    }
                    if crate::providers::cloudflare::oauth::scope_for(permission).is_none() {
                        return Err(format!(
                            "templates.{name}: no known Cloudflare OAuth scope for '{permission}'; \
                             use sign_in = \"token\" for permissions without a mapped OAuth scope"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Who owns the tokens omnifob mints: account-owned for OAuth sign-in or
    /// when a token sign-in names `account_id`, otherwise user-owned.
    pub fn minting(&self) -> CloudflareTokenType {
        if self.uses_oauth() || self.account_id.is_some() {
            CloudflareTokenType::Account
        } else {
            CloudflareTokenType::User
        }
    }
}

fn default_cloudflare_ttl() -> SignedDuration {
    SignedDuration::from_hours(1)
}

/// Fails unless a minted token's lifetime is longer than
/// [`crate::credentials::EXPIRY_MARGIN`]: a token that is never fresh would
/// be minted again on every use.
fn check_cloudflare_ttl(key: &str, ttl: SignedDuration) -> Result<(), String> {
    if ttl <= crate::credentials::EXPIRY_MARGIN {
        return Err(format!(
            "{key} must be longer than {:#}, which is when omnifob mints a token again",
            crate::credentials::EXPIRY_MARGIN
        ));
    }
    Ok(())
}

/// Fails unless each entry of `ips` is `current`, an IP address or a CIDR
/// range.
fn check_ips(key: &str, ips: &[String]) -> Result<(), String> {
    for ip in ips {
        if ip != "current" {
            crate::providers::cloudflare::ip_range(ip).map_err(|e| format!("{key}: {e:#}"))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudflareTokenType {
    /// Minted with a user-owned bootstrap token ("Create additional tokens").
    User,
    /// Minted with an account-owned bootstrap token ("Account API Tokens Edit")
    /// or a browser OAuth sign-in.
    Account,
}

/// A named set of permissions, written as they appear in the dashboard's API
/// names (e.g. "Workers Scripts Write"), never as IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CloudflareTemplate {
    pub permissions: Vec<String>,
    /// Permissions added when the account offers them and skipped otherwise,
    /// for products that are new, renamed or not enabled everywhere.
    #[serde(default)]
    pub optional: Vec<String>,
    #[serde(default, with = "opt_duration")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub ttl: Option<SignedDuration>,
    /// R2 buckets that bucket-level permissions ("Workers R2 Storage Bucket
    /// Item Write") apply to; "eu/name" for a bucket in a jurisdiction.
    #[serde(default)]
    pub r2_buckets: Vec<String>,
    /// Also hand out the S3-compatible credentials R2 derives from the token
    /// (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT_URL_S3`).
    #[serde(default)]
    pub s3: bool,
    /// Overrides the integration's `ips` for this template.
    #[serde(default)]
    pub ips: Option<Vec<String>>,
    /// Zones that zone-level permissions ("DNS Write") apply to, as domain
    /// names ("example.com", looked up in the account when a token is
    /// minted) or zone IDs. Empty means every zone in the account.
    #[serde(default)]
    pub zones: Vec<String>,
}

impl CloudflareTemplate {
    /// The checks a template gets when the config loads; errors start with
    /// the key, to follow `templates.<name>.`.
    fn validate(&self) -> Result<(), String> {
        if self.permissions.is_empty() {
            return Err("permissions must name at least one permission".to_string());
        }
        self.check_options()
    }

    /// The checks of everything but `permissions` being empty, which `fob
    /// cf add-template` runs before signing in, since it may still ask for
    /// the permissions.
    pub fn check_options(&self) -> Result<(), String> {
        for (key, list) in [
            ("permissions", &self.permissions),
            ("optional", &self.optional),
        ] {
            if list.iter().any(|p| p.trim().is_empty()) {
                return Err(format!("{key} must not contain an empty name"));
            }
        }
        if self.r2_buckets.iter().any(|b| b.trim().is_empty()) {
            return Err("r2_buckets must not contain an empty name".to_string());
        }
        // "name" or "<jurisdiction>/name"; the jurisdiction becomes part of
        // the S3 endpoint's host name.
        if let Some(bad) = self.r2_buckets.iter().find(|b| {
            let mut parts = b.split('/');
            let (first, second, more) = (parts.next(), parts.next(), parts.next());
            more.is_some()
                || first.is_none_or(str::is_empty)
                || second.is_some_and(str::is_empty)
                || (second.is_some()
                    && !first
                        .unwrap_or_default()
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric()))
        }) {
            return Err(format!(
                "r2_buckets entry '{bad}' must be a bucket name, or \"<jurisdiction>/<name>\" such as \"eu/logs\""
            ));
        }
        for zone in &self.zones {
            if zone.trim().is_empty() || zone.contains(['/', ' ', '*']) {
                return Err(format!(
                    "zones: '{zone}' is neither a domain name nor a zone ID"
                ));
            }
        }
        if let Some(ttl) = self.ttl {
            check_cloudflare_ttl("ttl", ttl)?;
        }
        if let Some(ips) = &self.ips {
            check_ips("ips", ips)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn sign_in_picks_how_cloudflare_signs_in() {
        let cf = |text: &str| match Config::parse(text)?.integrations.remove("c").unwrap() {
            Integration::Cloudflare(c) => Ok::<_, anyhow::Error>(c),
            _ => unreachable!(),
        };
        let error = |text: &str| format!("{:#}", Config::parse(text).unwrap_err());
        // The browser by default, which needs the OAuth client.
        let oauth = cf("[integrations.c]\ntype = \"cloudflare\"\nclient_id = \"x\"\n").unwrap();
        assert!(oauth.uses_oauth());
        assert_eq!(oauth.minting(), CloudflareTokenType::Account);
        assert!(
            error("[integrations.c]\ntype = \"cloudflare\"\n").contains("client_id is required")
        );
        let token = cf("[integrations.c]\ntype = \"cloudflare\"\nsign_in = \"token\"\n").unwrap();
        assert!(!token.uses_oauth());
        assert_eq!(token.minting(), CloudflareTokenType::User);
        let account = cf(
            "[integrations.c]\ntype = \"cloudflare\"\nsign_in = \"token\"\naccount_id = \"abc\"\n",
        )
        .unwrap();
        assert_eq!(account.minting(), CloudflareTokenType::Account);
        assert!(
            error(
                "[integrations.c]\ntype = \"cloudflare\"\nsign_in = \"token\"\nclient_id = \"x\"\n"
            )
            .contains("client_id belongs to sign_in = \"oauth\"")
        );
        assert!(
            error(
                "[integrations.c]\ntype = \"cloudflare\"\nclient_id = \"x\"\naccount_id = \"abc\"\n"
            )
            .contains("account_id and account_name belong to sign_in = \"token\"")
        );
        assert!(
            error(
                "[integrations.c]\ntype = \"cloudflare\"\nclient_id = \"x\"\naccount_name = \"me\"\n"
            )
            .contains("account_id and account_name belong to sign_in = \"token\"")
        );
    }

    #[test]
    fn account_ids_and_buckets_fit_their_urls() {
        let cf = |extra: &str| {
            Config::parse(&format!(
                "[integrations.c]\ntype = \"cloudflare\"\nsign_in = \"token\"\n{extra}\n"
            ))
            .map_err(|e| format!("{e:#}"))
        };
        assert!(cf("account_id = \"0123abcd\"").is_ok());
        assert!(cf("account_id = \"../zones\"").is_err());
        let bucket = |name: &str| {
            cf(&format!(
                "[integrations.c.templates.r2]\npermissions = [\"Workers R2 Storage Bucket Item Write\"]\nr2_buckets = [\"{name}\"]"
            ))
        };
        assert!(bucket("logs").is_ok());
        assert!(bucket("eu/logs").is_ok());
        for bad in ["/logs", "eu/", "a/b/c", "e.u/logs"] {
            assert!(bucket(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cloudflare_keys_are_checked() {
        let cf = |sign_in: &str, extra: &str| {
            Config::parse(&format!(
                "[integrations.c]\ntype = \"cloudflare\"\nsign_in = \"{sign_in}\"\n{extra}\n"
            ))
            .map_err(|e| format!("{e:#}"))
        };
        assert!(
            cf(
                "token",
                "ttl = \"6m\"\nips = [\"current\", \"203.0.113.7\", \"2001:db8::/32\"]"
            )
            .is_ok()
        );
        for (kind, extra, message) in [
            ("oauth", "", "client_id is required"),
            ("oauth", "client_id = \" \"", "client_id is required"),
            (
                "oauth",
                "client_id = \"x\"\n[integrations.c.templates.p]\npermissions = [\"Made Up Write\"]",
                "no known Cloudflare OAuth scope for 'Made Up Write'",
            ),
            (
                "token",
                "account_name = \"me\"",
                "account_name requires account_id",
            ),
            ("token", "ttl = \"5m\"", "ttl must be longer than 5m"),
            (
                "token",
                "session = \"5m\"",
                "session must be longer than 5m",
            ),
            (
                "token",
                "ips = [\"10.0.0.0/33\"]",
                "ips: '10.0.0.0/33' has an invalid prefix length",
            ),
            (
                "token",
                "ips = [\"example.com\"]",
                "ips: 'example.com' is not an IP address",
            ),
            (
                "token",
                "[integrations.c.templates.\"my pages\"]\npermissions = [\"Pages Write\"]",
                "templates: template name 'my pages' may contain only",
            ),
            (
                "token",
                "[integrations.c.templates.p]\npermissions = []",
                "templates.p.permissions must name at least one permission",
            ),
            (
                "token",
                "[integrations.c.templates.p]\npermissions = [\"Pages Write\"]\noptional = [\"\"]",
                "templates.p.optional must not contain an empty name",
            ),
            (
                "token",
                "[integrations.c.templates.p]\npermissions = [\"Pages Write\"]\nttl = \"4m\"",
                "templates.p.ttl must be longer than 5m",
            ),
            (
                "token",
                "[integrations.c.templates.p]\npermissions = [\"Pages Write\"]\nips = [\"1.2.3\"]",
                "templates.p.ips: '1.2.3'",
            ),
            (
                "token",
                "[integrations.c.templates.p]\npermissions = [\"DNS Write\"]\nzones = [\"*.example.com\"]",
                "templates.p.zones: '*.example.com' is neither",
            ),
            (
                "token",
                "account_id = \"abc\"\naccounts = [\"abc\"]",
                "set either account_id or accounts, not both",
            ),
            (
                "token",
                "accounts = []",
                "accounts must list at least one Cloudflare account ID",
            ),
            (
                "token",
                "accounts = [\"bad-id\"]",
                "accounts 'bad-id' must be a Cloudflare account ID",
            ),
        ] {
            let error = cf(kind, extra).unwrap_err();
            assert!(error.contains(message), "{extra}: {error}");
        }
        assert!(cf("token", "account_id = \"abc\"").is_ok());
        assert!(cf("token", "accounts = [\"abc123\", \"def456\"]").is_ok());
        assert!(cf("oauth", "client_id = \"x\"\naccounts = [\"abc123\"]").is_ok());
    }
}
