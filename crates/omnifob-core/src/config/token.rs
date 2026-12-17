//! The keys of the `token` integration.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::parse_url;

/// Long-lived tokens for providers without short-lived credentials.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    /// A known provider: its variable names, token check and console URL.
    #[serde(default)]
    pub preset: Option<String>,
    /// Secret name → environment variables that receive it. It replaces the
    /// preset's secrets and the fixed variables that come with them (such
    /// as unikraft's `UNIKRAFT_PROFILE_ENV`); set those under `vars`.
    #[serde(default)]
    pub secrets: BTreeMap<String, Vec<String>>,
    /// Non-secret variables exported along with the secrets.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Middle segment of the profile id; defaults to "default".
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub console: Option<String>,
    /// URL that answers 2xx when the token is sent as a bearer token (or in
    /// `verify_header`); it needs exactly one secret, and replaces the
    /// preset's check.
    #[serde(default)]
    pub verify_url: Option<String>,
    /// Header that carries the token to `verify_url` as it is, such as
    /// `PRIVATE-TOKEN`, instead of `Authorization: Bearer <token>`.
    #[serde(default)]
    pub verify_header: Option<String>,
    /// Whether a 403 from `verify_url` still proves the token valid, for
    /// providers whose narrowly scoped tokens may not read it.
    #[serde(default)]
    pub verify_forbidden_is_valid: bool,
    /// `false` stores the token without checking it, even for a preset that
    /// has a check.
    #[serde(default = "yes")]
    pub verify: bool,
    /// The browser in `[browsers]` that this integration's sign-ins and
    /// consoles open in; by default the system's.
    #[serde(default)]
    pub browser: Option<String>,
}

fn yes() -> bool {
    true
}

impl TokenConfig {
    pub(super) fn validate(&self) -> Result<(), String> {
        if let Some(name) = &self.preset {
            crate::providers::token::preset(name).map_err(|e| format!("preset: {e}"))?;
        } else if self.secrets.is_empty() {
            return Err(
                "a token integration needs a `preset` or a `secrets` table naming its secrets"
                    .to_string(),
            );
        }
        for (name, vars) in &self.secrets {
            if name.trim().is_empty() {
                return Err("secrets: a secret's name must not be empty".to_string());
            }
            if vars.is_empty() {
                return Err(format!(
                    "secrets.{name} must list the environment variables that receive it"
                ));
            }
            // Not quoted: a token written here by mistake would be printed.
            if let Some(i) = vars
                .iter()
                .position(|v| !crate::credentials::is_var_name(v))
            {
                return Err(format!(
                    "secrets.{name}[{i}] is {NOT_A_VAR_NAME}; the secret itself goes into \
                     `fob login`, not the config"
                ));
            }
        }
        for var in self.vars.keys() {
            if !crate::credentials::is_var_name(var) {
                return Err(format!("vars: '{var}' is {NOT_A_VAR_NAME}"));
            }
        }
        // One variable can hold one value: two secrets, or a secret (from
        // `secrets` or a `preset`) and a fixed variable, set to the same one
        // would leave which wins to the order they are exported in.
        let mut targets: BTreeMap<String, String> = BTreeMap::new();
        let secret_vars: Vec<(String, String)> = if self.secrets.is_empty() {
            self.preset
                .as_deref()
                .and_then(|name| crate::providers::token::preset(name).ok())
                .into_iter()
                .flat_map(|preset| {
                    preset.secrets.iter().flat_map(move |(_, vars)| {
                        vars.iter().map(move |var| {
                            ((*var).to_string(), format!("preset '{}'", preset.name))
                        })
                    })
                })
                .collect()
        } else {
            self.secrets
                .iter()
                .flat_map(|(name, vars)| {
                    vars.iter()
                        .map(move |var| (var.clone(), format!("secrets.{name}")))
                })
                .collect()
        };
        let fixed = self
            .vars
            .keys()
            .map(|var| (var.clone(), "vars".to_string()));
        for (var, key) in secret_vars.into_iter().chain(fixed) {
            if let Some(first) = targets.insert(var.clone(), key.clone()) {
                return Err(format!(
                    "{first} and {key} both set {var}; an environment variable can hold one value"
                ));
            }
        }
        if !self.verify {
            for (key, set) in [
                ("verify_url", self.verify_url.is_some()),
                ("verify_header", self.verify_header.is_some()),
                ("verify_forbidden_is_valid", self.verify_forbidden_is_valid),
            ] {
                if set {
                    return Err(format!(
                        "{key} describes a check, which `verify = false` turns off; drop one of them"
                    ));
                }
            }
        }
        if self.verify_url.is_none() {
            for (key, set) in [
                ("verify_header", self.verify_header.is_some()),
                ("verify_forbidden_is_valid", self.verify_forbidden_is_valid),
            ] {
                if set {
                    return Err(format!(
                        "{key} applies to the check at `verify_url`, which is not set"
                    ));
                }
            }
        }
        if let Some(header) = &self.verify_header {
            reqwest::header::HeaderName::from_bytes(header.as_bytes())
                .map_err(|_| format!("verify_header '{header}' is not an HTTP header name"))?;
        }
        if let Some(url) = &self.verify_url {
            let parsed = parse_url("verify_url", url)?;
            // The token goes to this URL: only over TLS, or to this machine.
            let host = parsed.host_str().unwrap_or_default();
            let loopback = host == "localhost"
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if parsed.scheme() != "https" && !loopback {
                return Err(format!(
                    "verify_url '{}' must be an https:// URL: the token is sent to it",
                    crate::redact::url(url)
                ));
            }
            let secrets = if self.secrets.is_empty() {
                self.preset
                    .as_deref()
                    .and_then(|name| crate::providers::token::preset(name).ok())
                    .map_or(0, |preset| preset.secrets.len())
            } else {
                self.secrets.len()
            };
            if secrets != 1 {
                return Err(format!(
                    "verify_url is sent one token, so it needs exactly one secret, not {secrets}"
                ));
            }
        }
        if let Some(url) = &self.console {
            parse_url("console", url)?;
        }
        Ok(())
    }
}

/// Why a name a shell cannot set is refused.
const NOT_A_VAR_NAME: &str =
    "not an environment variable name (letters, digits and _, not starting with a digit)";

#[cfg(test)]
mod tests {
    use crate::config::*;

    #[test]
    fn token_keys_are_checked() {
        let token = |extra: &str| {
            Config::parse(&format!("[integrations.t]\ntype = \"token\"\n{extra}\n"))
                .map_err(|e| format!("{e:#}"))
        };
        assert!(token("preset = \"hetzner\"\nvars = { HCLOUD_ENDPOINT = \"x\" }\nconsole = \"https://x.test/\"").is_ok());
        assert!(token("verify_url = \"http://127.0.0.1:8080/me\"\n[integrations.t.secrets]\nkey = [\"MY_KEY\"]").is_ok());
        assert!(token("preset = \"hetzner\"\nverify_url = \"https://x.test/me\"\nverify_header = \"PRIVATE-TOKEN\"\nverify_forbidden_is_valid = true").is_ok());
        assert!(token("preset = \"hetzner\"\nverify = false").is_ok());
        for (extra, message) in [
            ("", "needs a `preset` or a `secrets` table"),
            (
                "preset = \"nope\"",
                "preset: unknown token preset 'nope' (known: hetzner",
            ),
            (
                "[integrations.t.secrets]\nkey = []",
                "secrets.key must list the environment variables",
            ),
            (
                "[integrations.t.secrets]\nkey = [\"MY-KEY\"]",
                "secrets.key[0] is not an environment variable name",
            ),
            (
                "[integrations.t.secrets]\na = [\"MY_KEY\"]\nb = [\"OTHER\", \"MY_KEY\"]",
                "secrets.a and secrets.b both set MY_KEY",
            ),
            (
                "vars = { MY_KEY = \"x\" }\n[integrations.t.secrets]\na = [\"MY_KEY\"]",
                "secrets.a and vars both set MY_KEY",
            ),
            (
                "preset = \"hetzner\"\nvars = { HCLOUD_TOKEN = \"x\" }",
                "preset 'hetzner' and vars both set HCLOUD_TOKEN",
            ),
            (
                "preset = \"hetzner\"\nvars = { \"1X\" = \"y\" }",
                "vars: '1X' is not an environment variable name",
            ),
            (
                "preset = \"hetzner\"\nverify_url = \"http://api.example.com/me\"",
                "verify_url 'http://api.example.com/me' must be an https:// URL",
            ),
            (
                "preset = \"hetzner\"\nverify_url = \"me\"",
                "verify_url 'me' is not a URL",
            ),
            (
                "preset = \"scaleway\"\nverify_url = \"https://x.test/\"",
                "needs exactly one secret, not 2",
            ),
            (
                "preset = \"hetzner\"\nverify = false\nverify_url = \"https://x.test/\"",
                "verify_url describes a check, which `verify = false` turns off",
            ),
            (
                "preset = \"hetzner\"\nverify = false\nverify_forbidden_is_valid = true",
                "verify_forbidden_is_valid describes a check, which `verify = false` turns off",
            ),
            (
                "preset = \"hetzner\"\nverify_header = \"X-Key\"",
                "verify_header applies to the check at `verify_url`, which is not set",
            ),
            (
                "preset = \"hetzner\"\nverify_forbidden_is_valid = true",
                "verify_forbidden_is_valid applies to the check at `verify_url`",
            ),
            (
                "preset = \"hetzner\"\nverify_url = \"https://x.test/\"\nverify_header = \"X Key\"",
                "verify_header 'X Key' is not an HTTP header name",
            ),
            (
                "preset = \"hetzner\"\nconsole = \"ftp://x.test/\"",
                "console 'ftp://x.test/' must be an http:// or https:// URL",
            ),
        ] {
            let error = token(extra).unwrap_err();
            assert!(error.contains(message), "{extra}: {error}");
        }
    }
}
