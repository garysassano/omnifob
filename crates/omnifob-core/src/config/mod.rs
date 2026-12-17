//! User configuration: the integrations to sign in to.
//!
//! Each integration type's keys live in their own module; this one holds
//! the file as a whole, the checks every type shares, and durations.

mod agent;
mod aws;
mod azure;
mod browser;
mod cloudflare;
pub(crate) mod command;
mod edit;
mod gcp;
mod github;
mod labels;
mod token;

pub use self::agent::*;
pub use self::aws::*;
pub use self::azure::*;
pub use self::browser::*;
pub use self::cloudflare::*;
pub use self::command::*;
pub use self::edit::*;
pub use self::gcp::*;
pub use self::github::*;
pub use self::labels::*;
pub use self::token::*;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail};
use jiff::SignedDuration;
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Browsers, or profiles of one browser, that integrations open in,
    /// keyed by the name their `browser` key refers to.
    #[serde(default)]
    pub browsers: BTreeMap<String, Browser>,
    #[serde(default)]
    pub integrations: BTreeMap<String, Integration>,
    /// What commands run by a coding agent may use.
    #[serde(default)]
    pub agent: AgentConfig,
    /// The local audit log of credentials handed out.
    #[serde(default)]
    pub audit: AuditConfig,
    /// Default profiles per directory: a directory (absolute, or starting
    /// with `~/`) and the id of the profile that `fob exec` and `fob use`
    /// pick in it, and in every directory below it, when no profile is
    /// named. The longest matching directory wins.
    #[serde(default)]
    pub directories: BTreeMap<String, String>,
    /// The environment and access level of profiles, by pattern, which
    /// `fob list` shows; profiles no entry labels get guesses from their id.
    #[serde(default)]
    pub labels: Vec<Label>,
}

/// An identity source: something you sign in to once and that yields many
/// profiles.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawIntegration")]
pub enum Integration {
    AwsSso(AwsSsoConfig),
    AwsIam(AwsIamConfig),
    AwsLogin(AwsLoginConfig),
    Gcp(GcpConfig),
    Azure(AzureConfig),
    /// Cloudflare; `CloudflareConfig::sign_in` says how it signs in.
    Cloudflare(CloudflareConfig),
    Token(TokenConfig),
    Command(CommandConfig),
    GitHub(GitHubConfig),
}

impl Integration {
    pub fn kind(&self) -> &'static str {
        match self {
            Integration::AwsSso(_) => "aws-sso",
            Integration::AwsIam(_) => "aws-iam",
            Integration::AwsLogin(_) => "aws-login",
            Integration::Gcp(_) => "gcp",
            Integration::Azure(_) => "azure",
            Integration::Cloudflare(_) => "cloudflare",
            Integration::Token(_) => "token",
            Integration::Command(_) => "command",
            Integration::GitHub(_) => "github",
        }
    }

    /// Where its profiles are discovered: the part of the config that, once
    /// edited, makes what an earlier sync found someone else's. Everything
    /// else (filters, roles, templates) can be applied to those profiles
    /// again ([`crate::providers::active`]).
    pub fn source(&self) -> String {
        let mut parts = vec![self.kind()];
        match self {
            Integration::AwsSso(c) => {
                parts.extend([c.start_url.trim_end_matches('/'), &c.sso_region]);
            }
            Integration::Azure(c) => {
                parts.extend([c.cloud.login_host(), c.tenant.as_deref().unwrap_or("any")]);
            }
            Integration::Cloudflare(c) => {
                parts.push(if c.uses_oauth() { "oauth" } else { "token" });
                parts.extend(c.account_id.as_deref());
            }
            Integration::GitHub(c) => parts.push(&c.username),
            Integration::AwsIam(_)
            | Integration::AwsLogin(_)
            | Integration::Gcp(_)
            | Integration::Token(_)
            | Integration::Command(_) => {}
        }
        parts.join(" ")
    }

    /// The name of the browser this integration opens in, if it sets one.
    pub fn browser(&self) -> Option<&str> {
        match self {
            Integration::AwsSso(c) => c.browser.as_deref(),
            Integration::AwsIam(c) => c.browser.as_deref(),
            Integration::AwsLogin(c) => c.browser.as_deref(),
            Integration::Gcp(c) => c.browser.as_deref(),
            Integration::Azure(c) => c.browser.as_deref(),
            Integration::Cloudflare(c) => c.browser.as_deref(),
            Integration::Token(c) => c.browser.as_deref(),
            Integration::Command(c) => c.browser.as_deref(),
            Integration::GitHub(c) => c.browser.as_deref(),
        }
    }
}

/// The schema of an integration is that of the table written in the config
/// file, [`RawIntegration`], which it is converted from.
#[cfg(test)]
impl schemars::JsonSchema for Integration {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Integration".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        RawIntegration::json_schema(generator)
    }
}

/// The `type` values as written in the config file.
#[derive(Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "kebab-case")]
enum RawIntegration {
    AwsSso(AwsSsoConfig),
    AwsIam(AwsIamConfig),
    AwsLogin(AwsLoginConfig),
    Gcp(GcpConfig),
    Azure(AzureConfig),
    Cloudflare(CloudflareConfig),
    Token(TokenConfig),
    Command(CommandConfig),
    #[serde(rename = "github")]
    GitHub(GitHubConfig),
}

impl TryFrom<RawIntegration> for Integration {
    type Error = String;

    fn try_from(raw: RawIntegration) -> Result<Self, Self::Error> {
        Ok(match raw {
            RawIntegration::AwsSso(c) => {
                c.validate()?;
                Integration::AwsSso(c)
            }
            RawIntegration::AwsIam(c) => {
                c.validate()?;
                Integration::AwsIam(c)
            }
            RawIntegration::AwsLogin(c) => {
                c.validate()?;
                Integration::AwsLogin(c)
            }
            RawIntegration::Gcp(c) => {
                c.validate()?;
                Integration::Gcp(c)
            }
            RawIntegration::Azure(c) => {
                c.validate()?;
                Integration::Azure(c)
            }
            RawIntegration::Token(c) => {
                c.validate()?;
                Integration::Token(c)
            }
            RawIntegration::Command(c) => {
                c.validate()?;
                Integration::Command(c)
            }
            RawIntegration::GitHub(c) => {
                c.validate()?;
                Integration::GitHub(c)
            }
            RawIntegration::Cloudflare(c) => {
                match c.sign_in {
                    CloudflareSignIn::Token if c.client_id.is_some() => {
                        return Err("client_id belongs to sign_in = \"oauth\"".to_string());
                    }
                    CloudflareSignIn::Oauth
                        if c.account_id.is_some() || c.account_name.is_some() =>
                    {
                        return Err(
                            "account_id and account_name belong to sign_in = \"token\" (an \
                             account-owned bootstrap token); use accounts to restrict which \
                             accounts OAuth discovers"
                                .to_string(),
                        );
                    }
                    _ => {}
                }
                c.validate()?;
                Integration::Cloudflare(c)
            }
        })
    }
}

/// Fails when two configured entries, given as `(table, label, leaf)`,
/// would get the same profile id `<integration>/<slug of label>/<leaf>`,
/// naming both keys.
fn check_unique_ids<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a String, &'a str)>,
) -> Result<(), String> {
    let mut seen: BTreeMap<String, (&str, &String)> = BTreeMap::new();
    for (table, label, leaf) in entries {
        let id = format!("{}/{leaf}", crate::profile::slug(label));
        if let Some((other_table, other_label)) = seen.insert(id.clone(), (table, label)) {
            return Err(format!(
                "{other_table}.{other_label} and {table}.{label} would both be the profile \
                 <integration>/{id}; rename one of them"
            ));
        }
    }
    Ok(())
}

/// Fails unless `value` is an `https://` URL with a host, naming the key.
/// Fails when an optional key is set but blank, which reads as set and
/// means nothing.
pub(crate) fn check_not_blank(key: &str, value: Option<&str>) -> Result<(), String> {
    match value {
        Some(v) if v.trim().is_empty() => Err(format!("{key} must not be empty")),
        _ => Ok(()),
    }
}

pub(crate) fn check_https_url(key: &str, value: &str) -> Result<(), String> {
    let url = parse_url(key, value)?;
    if url.scheme() != "https" {
        return Err(format!(
            "{key} '{}' must be an https:// URL",
            crate::redact::url(value)
        ));
    }
    Ok(())
}

/// `value` as an absolute `http(s)://` URL with a host, naming the key and
/// the URL without the parts that may hold a secret.
fn parse_url(key: &str, value: &str) -> Result<reqwest::Url, String> {
    let shown = crate::redact::url(value);
    let url =
        reqwest::Url::parse(value).map_err(|e| format!("{key} '{shown}' is not a URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return Err(format!(
            "{key} '{shown}' must be an http:// or https:// URL"
        ));
    }
    Ok(url)
}

impl Config {
    /// Loads the config file; a missing file is an empty config.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(crate::Coded::wrap(
                    crate::Code::ConfigInvalid,
                    format!("reading {}", path.display()),
                    e.into(),
                )
                .with("path", path.display().to_string())
                .into());
            }
        };
        Self::parse(&text).map_err(|e| {
            crate::Coded::wrap(
                crate::Code::ConfigInvalid,
                format!("parsing {}", path.display()),
                e,
            )
            .with("path", path.display().to_string())
            .into()
        })
    }

    /// Parses a config. Integration names may contain only letters, digits,
    /// `.`, `_` and `-` (see [`check_name`]).
    ///
    /// ```
    /// use omnifob_core::{Config, Integration};
    ///
    /// let config = Config::parse(
    ///     r#"
    ///     [integrations.acme]
    ///     type = "aws-sso"
    ///     start_url = "https://acme.awsapps.com/start"
    ///     sso_region = "eu-west-1"
    ///     "#,
    /// )?;
    /// assert!(matches!(config.integration("acme")?, Integration::AwsSso(_)));
    ///
    /// // Every key is checked as the config loads, and the error names it.
    /// let err = Config::parse(
    ///     "[integrations.acme]\ntype = \"aws-sso\"\nstart_url = \"http://acme\"\nsso_region = \"eu-west-1\"",
    /// )
    /// .unwrap_err();
    /// assert!(format!("{err:#}").contains("start_url"));
    /// # anyhow::Ok(())
    /// ```
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut config: Self = toml::from_str(text)
            .map_err(|e| crate::redact::toml_error(text, e.message(), e.span()))?;
        for name in config.integrations.keys() {
            check_integration_name(name)?;
        }
        if let Err(e) = config.agent.validate() {
            bail!("[agent] {e}");
        }
        for (i, label) in config.labels.iter().enumerate() {
            if let Err(e) = label.validate() {
                bail!("labels[{i}]: {e}");
            }
        }
        for (dir, profile) in &config.directories {
            if let Err(e) = check_directory(dir, profile) {
                bail!("[directories] {e}");
            }
        }
        for (name, browser) in &config.browsers {
            if let Err(e) = browser.validate() {
                bail!("browser '{name}': {e}");
            }
        }
        // A browser fob knows may be named by its type without a table of
        // its own (`browser = "chrome"`); a table of that name still wins.
        let mut implied = BTreeMap::new();
        for (name, integration) in &config.integrations {
            let Some(browser) = integration.browser() else {
                continue;
            };
            if config.browsers.contains_key(browser) || implied.contains_key(browser) {
                continue;
            }
            match BrowserType::known(browser) {
                Some(kind) => {
                    implied.insert(browser.to_string(), Browser::of_type(kind));
                }
                None => {
                    let defined: Vec<_> = config.browsers.keys().map(String::as_str).collect();
                    bail!(
                        "integration '{name}' opens in browser '{browser}', which [browsers] does not define (defined: {}) and is not a browser type fob knows ({})",
                        if defined.is_empty() {
                            "none".to_string()
                        } else {
                            defined.join(", ")
                        },
                        BrowserType::KNOWN.join(", ")
                    );
                }
            }
        }
        config.browsers.extend(implied);
        Ok(config)
    }

    /// Additional offline checks beyond parsing: cross-section references
    /// (`[directories]` naming an unconfigured integration) and external files
    /// referenced by `[agent]` (`aws_policies[*].policy_file`).
    pub fn validate_offline(&self) -> anyhow::Result<()> {
        for (dir, profile) in &self.directories {
            if let Some((integration, _)) = profile.split_once('/')
                && !self.integrations.contains_key(integration)
            {
                let known: Vec<&str> = self.integrations.keys().map(String::as_str).collect();
                bail!(
                    "[directories] '{dir}' names integration '{integration}', which [integrations] does not define (defined: {})",
                    if known.is_empty() {
                        "none".to_string()
                    } else {
                        known.join(", ")
                    }
                );
            }
        }
        for (i, rule) in self.agent.aws_policies.iter().enumerate() {
            if let Some(path) = &rule.policy_file {
                agent::load_aws_policy_file(
                    path,
                    &format!("[agent] aws_policies[{i}].policy_file"),
                )?;
            }
        }
        Ok(())
    }

    /// The browser that integration `name` opens in, or `None` for the
    /// system's default browser.
    pub fn browser_for(&self, name: &str) -> anyhow::Result<Option<&Browser>> {
        Ok(self
            .integration(name)?
            .browser()
            .and_then(|browser| self.browsers.get(browser)))
    }

    /// The default profile for directory `cwd` from `[directories]`: the
    /// entry of the longest directory that is `cwd` or contains it, with the
    /// directory as written. `~` stands for `home`. Directories compare by
    /// whole components, and also as their real path when they hold a
    /// symbolic link, since the working directory has none.
    pub fn directory_profile(&self, cwd: &Path, home: Option<&Path>) -> Option<(&str, &str)> {
        self.directories
            .iter()
            .filter_map(|(dir, profile)| {
                let path = match dir.strip_prefix('~') {
                    Some(rest) => home?.join(rest.trim_start_matches(['/', '\\'])),
                    None => std::path::PathBuf::from(dir),
                };
                let real = std::fs::canonicalize(&path).ok();
                let cwd = comparable(cwd);
                let depth = [Some(path), real]
                    .into_iter()
                    .flatten()
                    .map(|p| comparable(&p))
                    .filter(|p| cwd.starts_with(p))
                    .map(|p| p.components().count())
                    .max()?;
                Some((depth, dir.as_str(), profile.as_str()))
            })
            .max_by_key(|(depth, ..)| *depth)
            .map(|(_, dir, profile)| (dir, profile))
    }

    pub fn integration(&self, name: &str) -> anyhow::Result<&Integration> {
        self.integrations.get(name).ok_or_else(|| {
            let known: Vec<_> = self.integrations.keys().map(String::as_str).collect();
            crate::Coded::new(
                crate::Code::IntegrationNotFound,
                format!(
                    "no integration named '{name}' (configured: {})",
                    known.join(", ")
                ),
            )
            .with("integration", name)
            .with("configured", known)
            .into()
        })
    }
}

/// A path as directories compare: on Windows, without the `\\?\` prefix
/// `canonicalize` adds and in lower case, as the file system ignores case;
/// elsewhere as it is.
fn comparable(path: &Path) -> std::path::PathBuf {
    if cfg!(windows) {
        let text = path.to_string_lossy();
        let text = match text.strip_prefix(r"\\?\UNC\") {
            Some(rest) => format!(r"\\{rest}"),
            None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_string(),
        };
        std::path::PathBuf::from(text.to_lowercase())
    } else {
        path.to_path_buf()
    }
}

/// Fails unless a `[directories]` entry names an absolute directory, or
/// one under `~/`, and a profile id.
fn check_directory(dir: &str, profile: &str) -> Result<(), String> {
    let home_relative = dir == "~" || dir.starts_with("~/") || dir.starts_with("~\\");
    if !home_relative && !Path::new(dir).is_absolute() {
        return Err(format!(
            "'{dir}' must be an absolute directory or start with ~/"
        ));
    }
    if profile.is_empty() || profile.split('/').any(str::is_empty) {
        return Err(format!(
            "'{dir}' must name a profile id, such as \"acme/prod/ReadOnly\""
        ));
    }
    Ok(())
}

/// Fails unless `name` is non-empty, made of ASCII letters, digits, `.`, `_`
/// and `-`, and does not start with `-` (the command line would read it as
/// an option). Integration names go into profile ids, the AWS config's
/// `credential_process` lines, keychain keys, lock files and the WSL vault's
/// file names; template names into profile ids.
pub fn check_name(what: &str, name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        bail!("{what} must not be empty");
    }
    if name.starts_with('-') {
        bail!("{what} '{name}' must not start with '-'");
    }
    // Names become path segments (lock files, the vault's files).
    if name == "." || name == ".." {
        bail!("{what} must not be '{name}'");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!("{what} '{name}' may contain only letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

/// The longest integration name. It is part of file names, where a capital
/// takes three characters.
const LONGEST_INTEGRATION_NAME: usize = 64;

/// [`check_name`] for the name of an integration.
pub fn check_integration_name(name: &str) -> anyhow::Result<()> {
    check_name("integration name", name)?;
    if name.len() > LONGEST_INTEGRATION_NAME {
        bail!("integration name '{name}' is longer than {LONGEST_INTEGRATION_NAME} characters");
    }
    Ok(())
}

/// Parses durations written like "1h", "30m" or "1h 30m".
pub fn parse_duration(s: &str) -> anyhow::Result<SignedDuration> {
    let d: SignedDuration = s
        .parse()
        .with_context(|| format!("invalid duration '{s}' (try \"1h\" or \"30m\")"))?;
    if d.is_negative() || d.is_zero() {
        bail!("duration '{s}' must be positive");
    }
    Ok(d)
}

mod duration {
    use jiff::SignedDuration;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Written the way it is read, as "1h" or "30m" (the schema's default).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn serialize<S: Serializer>(d: &SignedDuration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{d:#}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SignedDuration, D::Error> {
        let s = String::deserialize(d)?;
        super::parse_duration(&s).map_err(serde::de::Error::custom)
    }
}

mod opt_duration {
    use jiff::SignedDuration;
    use serde::{Deserialize, Deserializer, Serializer};

    /// Written the way it is read, as "1h" or "30m".
    pub fn serialize<S: Serializer>(d: &Option<SignedDuration>, s: S) -> Result<S::Ok, S::Error> {
        match d {
            Some(d) => s.serialize_str(&format!("{d:#}")),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<SignedDuration>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| super::parse_duration(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_leaves_out_what_may_be_secret() {
        let config = Config::parse(
            r#"
            [integrations.g]
            type = "gcp"
            client_id = "shown-id"
            client_secret = "sentinel-7f3a"

            [integrations.c]
            type = "command"
            command = ["shown-program", "--password=sentinel-7f3a"]
            console = "https://u:sentinel-7f3a@shown.test/?k=sentinel-7f3a"
            "#,
        )
        .unwrap();
        for debug in [format!("{config:?}"), format!("{config:#?}")] {
            for shown in ["shown-id", "shown-program", "https://shown.test/"] {
                assert!(debug.contains(shown), "{shown}");
            }
            assert!(!debug.contains("sentinel"));
        }
    }

    #[test]
    fn parses_both_integration_kinds() {
        let config = Config::parse(
            r#"
            [integrations.acme]
            type = "aws-sso"
            start_url = "https://acme.awsapps.com/start"
            sso_region = "eu-central-1"

            [integrations.cf]
            type = "cloudflare"
            sign_in = "token"
            account_id = "abc"
            ttl = "8h"

            [integrations.cf.templates.pages]
            permissions = ["Pages Write"]
            ttl = "30m"
            "#,
        )
        .unwrap();

        assert!(matches!(
            &config.integrations["acme"],
            Integration::AwsSso(_)
        ));

        let Integration::Cloudflare(cf) = &config.integrations["cf"] else {
            panic!()
        };
        assert_eq!(cf.ttl, SignedDuration::from_hours(8));
        assert_eq!(cf.sign_in, CloudflareSignIn::Token);
        assert_eq!(cf.minting(), CloudflareTokenType::Account);
        assert_eq!(
            cf.templates["pages"].ttl,
            Some(SignedDuration::from_mins(30))
        );
    }

    #[test]
    fn integration_names_are_letters_digits_dots_underscores_and_hyphens() {
        let parse = |name: &str| {
            Config::parse(&format!(
                "[integrations.\"{name}\"]\ntype = \"cloudflare\"\nsign_in = \"token\"\n"
            ))
        };
        assert!(parse("Acme_prod-2.eu").is_ok());
        for bad in ["a/b", "a b", "a\"b", "é", "a:b", "", "-a"] {
            assert!(parse(&bad.replace('"', "\\\"")).is_err(), "{bad}");
        }
        let err = parse("my portal").unwrap_err().to_string();
        assert_eq!(
            err,
            "integration name 'my portal' may contain only letters, digits, '.', '_' and '-'"
        );
    }

    /// Windows paths ignore case, and the working directory may carry the
    /// `\\?\` prefix a canonical path has.
    #[cfg(windows)]
    #[test]
    fn windows_directories_ignore_case_and_verbatim_prefixes() {
        let config =
            Config::parse("[directories]\n'C:\\Code\\Acme' = \"acme/dev/Admin\"\n").unwrap();
        for cwd in [r"c:\code\acme\app", r"\\?\C:\CODE\Acme"] {
            assert_eq!(
                config.directory_profile(Path::new(cwd), None),
                Some((r"C:\Code\Acme", "acme/dev/Admin")),
                "{cwd}"
            );
        }
    }

    #[test]
    fn blank_optional_values_are_refused() {
        let base =
            |extra: &str| parse_error(&format!("[integrations.u]\ntype = \"aws-iam\"\n{extra}\n"));
        assert!(base("mfa_serial = \" \"").contains("mfa_serial must not be empty"));
        assert!(base("account = \"\"").contains("account must not be empty"));
        let gcp = parse_error("[integrations.g]\ntype = \"gcp\"\nprojects = []\n");
        assert!(gcp.contains("projects must name"), "{gcp}");
        let chained = parse_error(
            "[integrations.p]\ntype = \"aws-sso\"\nstart_url = \"https://x.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n[integrations.p.chained.c]\nvia_account_id = \"111111111111\"\nvia_role = \"A\"\nrole_name = \"R\"\naccounts = [\"222222222222\"]\nexternal_id = \"\"\n",
        );
        assert!(
            chained.contains("external_id must not be empty"),
            "{chained}"
        );
    }

    #[test]
    fn directories_pick_a_default_profile_by_longest_prefix() {
        let root = std::env::temp_dir().join(format!("omnifob-dirs-{}", std::process::id()));
        let home = root.join("home");
        std::fs::create_dir_all(home.join("git/acme/api")).unwrap();
        let text = format!(
            r#"
            [directories]
            "~/git/acme" = "acme/dev/Admin"
            "~/git/acme/api" = "acme/prod/ReadOnly"
            "{}" = "cf/personal/workers"
            "#,
            root.join("other").display().to_string().replace('\\', "/")
        );
        let config = Config::parse(&text).unwrap();
        let pick = |cwd: &Path| config.directory_profile(cwd, Some(&home)).map(|(_, p)| p);
        assert_eq!(pick(&home.join("git/acme")), Some("acme/dev/Admin"));
        assert_eq!(pick(&home.join("git/acme/web/src")), Some("acme/dev/Admin"));
        assert_eq!(
            pick(&home.join("git/acme/api/src")),
            Some("acme/prod/ReadOnly")
        );
        // Whole components only: acme-old is not under acme.
        assert_eq!(pick(&home.join("git/acme-old")), None);
        assert_eq!(pick(&root.join("other/x")), Some("cf/personal/workers"));
        // Without a home directory, `~` entries match nothing.
        assert_eq!(config.directory_profile(&home.join("git/acme"), None), None);
        #[cfg(unix)]
        {
            // A configured directory that is a symbolic link matches its target.
            std::os::unix::fs::symlink(home.join("git"), home.join("code")).unwrap();
            let linked =
                Config::parse("[directories]\n\"~/code/acme\" = \"acme/dev/Admin\"\n").unwrap();
            // The working directory as the OS reports it, with links
            // resolved: macOS's temporary directory is under a link.
            let cwd = std::fs::canonicalize(home.join("git/acme"))
                .unwrap()
                .join("x");
            assert_eq!(
                linked.directory_profile(&cwd, Some(&home)),
                Some(("~/code/acme", "acme/dev/Admin"))
            );
        }
        std::fs::remove_dir_all(&root).unwrap();

        for (entry, message) in [
            ("\"git/acme\" = \"a/b/c\"", "must be an absolute directory"),
            ("\"~/x\" = \"\"", "must name a profile id"),
            ("\"~/x\" = \"a//c\"", "must name a profile id"),
        ] {
            let error = parse_error(&format!("[directories]\n{entry}\n"));
            assert!(error.contains(message), "{entry}: {error}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(
            parse_duration("1h 30m").unwrap(),
            SignedDuration::from_mins(90)
        );
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("soon").is_err());
    }

    /// The error a config made of `text` fails with, with its causes.
    pub(super) fn parse_error(text: &str) -> String {
        format!("{:#}", Config::parse(text).unwrap_err())
    }

    /// The JSON Schema published for editors and taplo, generated from the
    /// types the config is read into, so it cannot drift from them.
    fn config_schema() -> String {
        let schema = schemars::generate::SchemaSettings::draft07()
            .into_generator()
            .into_root_schema_for::<Config>();
        let mut value = serde_json::to_value(&schema).unwrap();
        without_null(&mut value);
        exact_variants(&mut value);
        refs_alone(&mut value);
        let object = value.as_object_mut().unwrap();
        object.insert(
            "$id".into(),
            "https://raw.githubusercontent.com/garysassano/omnifob/main/schema/config.schema.json"
                .into(),
        );
        object.insert("title".into(), "omnifob config.toml".into());
        serde_json::to_string_pretty(&value).unwrap() + "\n"
    }

    /// Takes `null` out of a schema: TOML has none, and an optional key is
    /// one that may be left out, which `required` already says.
    fn without_null(value: &mut serde_json::Value) {
        use serde_json::Value;
        match value {
            Value::Object(object) => {
                if object.get("default") == Some(&Value::Null) {
                    object.remove("default");
                }
                if let Some(Value::Array(types)) = object.get_mut("type") {
                    types.retain(|t| t != "null");
                    if let [only] = types.as_slice() {
                        let only = only.clone();
                        object.insert("type".into(), only);
                    }
                }
                if let Some(Value::Array(any)) = object.get_mut("anyOf") {
                    any.retain(|s| s.get("type").is_none_or(|t| t != "null"));
                    if let [only] = any.as_slice() {
                        let only = only.as_object().cloned().unwrap_or_default();
                        object.remove("anyOf");
                        object.extend(only);
                    }
                }
                object.values_mut().for_each(without_null);
            }
            Value::Array(items) => items.iter_mut().for_each(without_null),
            _ => {}
        }
    }

    /// Narrows the parts of the schema that the config types share between
    /// types the loader tells apart: the two Cloudflare sign-in modes,
    /// the two GitHub sign-in modes, `command` and the other browsers, and
    /// the token presets.
    fn exact_variants(schema: &mut serde_json::Value) {
        use serde_json::{Value, json};
        let definitions = schema["definitions"].as_object_mut().unwrap();
        let sign_in_descriptions: std::collections::BTreeMap<String, Value> = definitions
            .remove("GitHubSignIn")
            .and_then(|v| v["oneOf"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| {
                Some((
                    v["const"].as_str()?.to_string(),
                    v.get("description").cloned().unwrap_or(Value::Null),
                ))
            })
            .collect();
        let cloudflare_descriptions: std::collections::BTreeMap<String, Value> = definitions
            .remove("CloudflareSignIn")
            .and_then(|v| v["oneOf"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| {
                Some((
                    v["const"].as_str()?.to_string(),
                    v.get("description").cloned().unwrap_or(Value::Null),
                ))
            })
            .collect();
        let mut cloudflare_variants: Option<(usize, Vec<Value>)> = None;
        let mut github_variants: Option<(usize, Vec<Value>)> = None;
        for (idx, variant) in definitions["Integration"]["oneOf"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            let kind = variant["properties"]["type"]["const"].clone();
            let properties = variant["properties"].as_object_mut().unwrap();
            match kind.as_str() {
                Some("cloudflare") => {
                    let sign_in_prop = |mode: &str| {
                        let mut obj = serde_json::Map::new();
                        obj.insert("const".into(), json!(mode));
                        obj.insert("type".into(), json!("string"));
                        if let Some(desc) = cloudflare_descriptions.get(mode)
                            && !desc.is_null()
                        {
                            obj.insert("description".into(), desc.clone());
                        }
                        Value::Object(obj)
                    };
                    let mut oauth = variant.clone();
                    {
                        let props = oauth["properties"].as_object_mut().unwrap();
                        props.remove("account_id");
                        props.remove("account_name");
                        props["sign_in"] = sign_in_prop("oauth");
                        let required = oauth["required"].as_array_mut().unwrap();
                        required.push("client_id".into());
                    }
                    let mut token = variant.clone();
                    {
                        let props = token["properties"].as_object_mut().unwrap();
                        props.remove("client_id");
                        props["sign_in"] = sign_in_prop("token");
                        token["required"]
                            .as_array_mut()
                            .unwrap()
                            .push("sign_in".into());
                    }
                    cloudflare_variants = Some((idx, vec![oauth, token]));
                }
                Some("token") => {
                    let names: Vec<&str> = crate::providers::token::PRESETS
                        .iter()
                        .map(|p| p.name)
                        .collect();
                    properties["preset"]["enum"] = json!(names);
                }
                Some("command") => {
                    properties["command"]["minItems"] = json!(1);
                }
                Some("github") => {
                    let sign_in_prop = |mode: &str| {
                        let mut obj = serde_json::Map::new();
                        obj.insert("const".into(), json!(mode));
                        obj.insert("type".into(), json!("string"));
                        if let Some(desc) = sign_in_descriptions.get(mode)
                            && !desc.is_null()
                        {
                            obj.insert("description".into(), desc.clone());
                        }
                        Value::Object(obj)
                    };
                    let mut oauth = variant.clone();
                    {
                        let props = oauth["properties"].as_object_mut().unwrap();
                        props.remove("token");
                        props.remove("owner");
                        props["sign_in"] = sign_in_prop("oauth");
                    }
                    let mut token = variant.clone();
                    {
                        let props = token["properties"].as_object_mut().unwrap();
                        props.remove("client_id");
                        props.remove("oauth_app");
                        props["sign_in"] = sign_in_prop("token");
                        token["required"]
                            .as_array_mut()
                            .unwrap()
                            .push("sign_in".into());
                    }
                    github_variants = Some((idx, vec![oauth, token]));
                }
                _ => {}
            }
        }
        // The later variant first, so the earlier one's index still holds.
        let mut splits: Vec<_> = [cloudflare_variants, github_variants]
            .into_iter()
            .flatten()
            .collect();
        splits.sort_by_key(|(idx, _)| std::cmp::Reverse(*idx));
        for (idx, variants) in splits {
            let one_of = definitions["Integration"]["oneOf"].as_array_mut().unwrap();
            one_of.splice(idx..=idx, variants);
        }
        // `type = "command"` takes its program in `command`, which the
        // browsers fob knows refuse, as they refuse `engine`; `path` and
        // `profile` are theirs alone.
        let browser = definitions["Browser"].clone();
        let known_types: Vec<Value> = definitions
            .remove("BrowserType")
            .and_then(|v| v["oneOf"].as_array().cloned())
            .map(|e| e.into_iter().filter(|t| t["const"] != "command").collect())
            .unwrap_or_default();
        assert!(!known_types.is_empty(), "BrowserType is a oneOf of names");
        let mut command = browser.clone();
        let mut known = browser.clone();
        {
            let properties = command["properties"].as_object_mut().unwrap();
            properties.remove("path");
            properties.remove("profile");
            properties["type"] = json!({ "const": "command", "type": "string" });
            properties["command"]["minItems"] = json!(1);
            properties["command"]
                .as_object_mut()
                .unwrap()
                .remove("default");
            command["required"] = json!(["type", "command"]);
            command.as_object_mut().unwrap().remove("description");
        }
        {
            let properties = known["properties"].as_object_mut().unwrap();
            properties.remove("command");
            properties.remove("engine");
            let description = properties["type"]["description"].clone();
            properties["type"] = json!({ "oneOf": known_types, "description": description });
            known.as_object_mut().unwrap().remove("description");
        }
        definitions.insert(
            "Browser".into(),
            json!({
                "description": browser["description"],
                "oneOf": [known, command],
            }),
        );
        // `ChainedRule::role_name` uses a sentinel default internally to tell
        // an omitted key from an explicit blank string; the schema has none.
        definitions["ChainedRule"]["properties"]["role_name"]
            .as_object_mut()
            .unwrap()
            .remove("default");
        // Every integration's `browser` accepts either a built-in browser type
        // (for editor completion) or any custom name defined in `[browsers]`.
        definitions.insert(
            "BrowserName".into(),
            json!({
                "anyOf": [
                    { "enum": BrowserType::KNOWN, "type": "string" },
                    { "type": "string" },
                ],
            }),
        );
        for variant in definitions["Integration"]["oneOf"].as_array_mut().unwrap() {
            if let Some(prop) = variant["properties"]
                .as_object_mut()
                .and_then(|p| p.get_mut("browser"))
            {
                let description = prop.get("description").cloned();
                let mut obj = serde_json::Map::new();
                if let Some(desc) = description {
                    obj.insert("description".into(), desc);
                }
                obj.insert("$ref".into(), json!("#/definitions/BrowserName"));
                *prop = Value::Object(obj);
            }
        }
    }

    /// Draft 07 ignores every keyword next to `$ref`, descriptions too, so a
    /// `$ref` with company goes into an `allOf` of its own.
    fn refs_alone(value: &mut serde_json::Value) {
        use serde_json::{Value, json};
        match value {
            Value::Object(object) => {
                if object.len() > 1
                    && let Some(reference) = object.remove("$ref")
                {
                    object.insert("allOf".into(), json!([{ "$ref": reference }]));
                }
                object.values_mut().for_each(refs_alone);
            }
            Value::Array(items) => items.iter_mut().for_each(refs_alone),
            _ => {}
        }
    }

    #[test]
    fn the_published_schema_matches_the_config() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/config.schema.json");
        let schema = config_schema();
        if std::env::var_os("OMNIFOB_WRITE_SCHEMA").is_some() {
            std::fs::write(&path, &schema).unwrap();
        }
        let published = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            published.replace("\r\n", "\n") == schema,
            "schema/config.schema.json is out of date; regenerate it with \
             `OMNIFOB_WRITE_SCHEMA=1 cargo test -p omnifob-core --lib published_schema`"
        );
    }
}
