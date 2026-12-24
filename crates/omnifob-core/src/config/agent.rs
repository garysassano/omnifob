//! `[agent]`: what commands run by a coding agent may use.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::path::Path;

use aws_lc_rs::digest;
use jiff::SignedDuration;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};

use super::{home_relative, opt_duration};

/// AWS STS `GetScopedCredentials` accepts a `Policy` of at most 2,048
/// characters.
pub const MAX_AWS_SCOPE_POLICY_BYTES: usize = 2_048;

/// 16 lowercase hex digits of the SHA-256 digest of a canonical IAM policy
/// document, used in CloudTrail `ScopedSessionDescription` and `Debug`
/// output so policies are traceable without logging their text.
pub fn aws_policy_short_digest(normal: &str) -> String {
    let hash = digest::digest(&digest::SHA256, normal.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &hash.as_ref()[..8] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Parses, validates, and canonicalizes an IAM scope-down policy JSON
/// document: rejects invalid JSON, non-objects, duplicate object keys,
/// characters outside AWS IAM's `U+0020..=U+00FF` + tab/LF/CR set, and
/// documents over AWS's 2,048-byte `Policy` limit. Produces deterministic
/// compact JSON with sorted object keys independent of `serde_json`
/// feature flags, without quoting the policy text in errors.
pub fn compact_aws_policy(raw: &str, label: &str) -> Result<String, String> {
    let error = RefCell::new(None);
    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = PolicyNodeSeed {
        path: String::new(),
        error: &error,
    }
    .deserialize(&mut de)
    .and_then(|node| de.end().map(|()| node));
    let node = match parsed {
        Ok(node) => node,
        Err(e) => {
            return Err(match error.into_inner() {
                Some(reason) => format!("{label}: {reason}"),
                None => format!("{label}: not valid JSON: {e}"),
            });
        }
    };
    if !matches!(node, PolicyNode::Object(_)) {
        return Err(format!("{label}: IAM policy must be a JSON object"));
    }
    let compact =
        serde_json::to_string(&node).map_err(|e| format!("{label}: serialising policy: {e}"))?;
    if compact.len() > MAX_AWS_SCOPE_POLICY_BYTES {
        return Err(format!(
            "{label}: compacted policy is {} bytes, over STS GetScopedCredentials' {MAX_AWS_SCOPE_POLICY_BYTES}-byte limit",
            compact.len()
        ));
    }
    Ok(compact)
}

enum PolicyNode {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<PolicyNode>),
    Object(BTreeMap<String, PolicyNode>),
}

impl Serialize for PolicyNode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(map) => {
                let mut out = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    out.serialize_entry(k, v)?;
                }
                out.end()
            }
        }
    }
}

fn valid_iam_policy_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{0020}'..='\u{00FF}')
}

fn check_iam_chars(s: &str, path: &str) -> Result<(), String> {
    if s.chars().all(valid_iam_policy_char) {
        return Ok(());
    }
    if path.is_empty() {
        Err("contains a character outside U+0020 to U+00FF".to_string())
    } else {
        Err(format!(
            "contains a character outside U+0020 to U+00FF in {}",
            cut(path, SHOWN_PATH)
        ))
    }
}

/// The most characters of a key, and of a path of keys, an error repeats.
const SHOWN_KEY: usize = 64;
const SHOWN_PATH: usize = 256;

/// `text` cut to `limit` characters.
fn cut(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

/// A key as an error shows it: on one line, whatever is in it, and not long.
fn shown_key(key: &str) -> String {
    cut(&key.escape_debug().to_string(), SHOWN_KEY)
}

fn child_path(parent: &str, key: &str) -> String {
    let key = shown_key(key);
    if parent.is_empty() {
        key
    } else {
        format!("{parent}.{key}")
    }
}

struct PolicyNodeSeed<'a> {
    path: String,
    error: &'a RefCell<Option<String>>,
}

impl<'de> DeserializeSeed<'de> for PolicyNodeSeed<'_> {
    type Value = PolicyNode;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for PolicyNodeSeed<'_> {
    type Value = PolicyNode;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(PolicyNode::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(PolicyNode::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(PolicyNode::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(PolicyNode::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(PolicyNode::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if let Err(reason) = check_iam_chars(v, &self.path) {
            *self.error.borrow_mut() = Some(reason);
            return Err(de::Error::custom("invalid IAM policy character"));
        }
        Ok(PolicyNode::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if let Err(reason) = check_iam_chars(&v, &self.path) {
            *self.error.borrow_mut() = Some(reason);
            return Err(de::Error::custom("invalid IAM policy character"));
        }
        Ok(PolicyNode::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(PolicyNodeSeed {
            path: format!("{}[{}]", self.path, items.len()),
            error: self.error,
        })? {
            items.push(item);
        }
        Ok(PolicyNode::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let next_path = child_path(&self.path, &key);
            if let Err(reason) = check_iam_chars(&key, &next_path) {
                *self.error.borrow_mut() = Some(reason);
                return Err(de::Error::custom("invalid IAM policy character"));
            }
            if entries.contains_key(&key) {
                let escaped = shown_key(&key);
                let reason = if self.path.is_empty() {
                    format!("repeats the key \"{escaped}\"")
                } else {
                    format!(
                        "repeats the key \"{escaped}\" in {}",
                        cut(&self.path, SHOWN_PATH)
                    )
                };
                *self.error.borrow_mut() = Some(reason);
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let value = map.next_value_seed(PolicyNodeSeed {
                path: next_path,
                error: self.error,
            })?;
            entries.insert(key, value);
        }
        Ok(PolicyNode::Object(entries))
    }
}

/// Reads an IAM scope-down policy file (`~/` expanded) and compacts it.
pub fn load_aws_policy_file(path: &str, label: &str) -> anyhow::Result<String> {
    let expanded = expand_tilde(path)?;
    let raw = std::fs::read_to_string(&expanded)
        .map_err(|e| anyhow::anyhow!("{label}: reading {}: {e}", expanded.display()))?;
    compact_aws_policy(&raw, label).map_err(|e| anyhow::anyhow!("{e}"))
}

fn expand_tilde(path: &str) -> anyhow::Result<std::path::PathBuf> {
    match home_relative(path) {
        Some(rest) => {
            let home = std::env::home_dir()
                .filter(|home| home.is_absolute())
                .ok_or_else(|| anyhow::anyhow!("cannot expand '{path}': home directory unknown"))?;
            Ok(home.join(rest))
        }
        None => Ok(std::path::PathBuf::from(path)),
    }
}

/// An AWS scope-down policy rule under `[[agent.aws_policies]]`.
/// The first matching entry wins.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAwsPolicy {
    /// Profile id patterns this policy applies to (same syntax as
    /// `[agent] profiles`, e.g. `"acme/prod/*"`, or `"*/*/*"` for a default
    /// covering every AWS profile).
    pub profiles: Vec<String>,
    /// Inline IAM scope-down policy JSON passed to STS `GetScopedCredentials`
    /// (at most 2,048 characters compacted).
    #[serde(default)]
    pub policy: Option<String>,
    /// Path to an IAM scope-down policy JSON file (`~/` expanded).
    #[serde(default)]
    pub policy_file: Option<String>,
}

/// Inline IAM policies can name sensitive resources, so `Debug` prints only
/// the canonical digest rather than the policy text.
impl fmt::Debug for AgentAwsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let policy = self.policy.as_deref().map(|raw| {
            compact_aws_policy(raw, "policy")
                .map(|normal| format!("sha256:{}", aws_policy_short_digest(&normal)))
                .unwrap_or_else(|_| "<invalid>".to_string())
        });
        f.debug_struct("AgentAwsPolicy")
            .field("profiles", &self.profiles)
            .field("policy", &policy)
            .field("policy_file", &self.policy_file)
            .finish()
    }
}

/// Limits on what a coding agent can get, under `[agent]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Profile ids agents may get credentials for, as patterns in which `*`
    /// stands for any characters within one `/`-separated segment, e.g.
    /// `"acme/dev/*"` or `"*/*/ReadOnly"`. Unset, agents may use every profile.
    #[serde(default)]
    pub profiles: Option<Vec<String>>,
    /// Profile ids agents may not get credentials for, as patterns like
    /// those of `profiles`, checked after it: break-glass and other roles
    /// that agents should leave to people, e.g. `"*/*/admin-root"`.
    #[serde(default)]
    pub exclude_profiles: Vec<String>,
    /// The longest lifetime of credentials an agent gets, e.g. "15m".
    /// Where omnifob chooses the lifetime (Cloudflare tokens, chained and IAM
    /// users' roles, cross-partition roles, Google service accounts, and
    /// `command` integrations that set `ttl`), longer ones are asked for
    /// with this lifetime; AWS sessions whose length the provider sets are
    /// shortened with STS `GetScopedCredentials`. Neither is cached. At
    /// least 15 minutes, the shortest AWS session.
    #[serde(default, with = "opt_duration")]
    pub max_ttl: Option<SignedDuration>,
    /// Whether `fob exec` mints a Cloudflare token for each command an
    /// agent runs and deletes it when the command ends, as `--revoke` does.
    #[serde(default)]
    pub auto_revoke: bool,
    /// Whether to mark sessions and tokens an agent gets on the provider's
    /// side: AWS session name `omnifob-agent`, shortened-session description
    /// `fob exec (agent)`, Cloudflare token name `omnifob-agent <template>`,
    /// and Entra ID `client_session` under Copilot. Off by default, so an
    /// agent looks like the user in cloud audit trails unless opted in.
    #[serde(default)]
    pub mark: bool,
    /// AWS scope-down policies passed to STS `GetScopedCredentials` when an
    /// agent uses a matching AWS profile; the first matching entry wins. Use
    /// `profiles = ["*/*/*"]` on a final entry for a default across all AWS
    /// profiles.
    #[serde(default)]
    pub aws_policies: Vec<AgentAwsPolicy>,
}

impl AgentConfig {
    /// Whether an agent may get credentials for `profile_id`: `profiles`
    /// lets it in (or is unset) and `exclude_profiles` does not keep it out.
    pub fn allows(&self, profile_id: &str) -> bool {
        self.profiles
            .as_ref()
            .is_none_or(|patterns| patterns.iter().any(|p| matches_pattern(p, profile_id)))
            && !self
                .exclude_profiles
                .iter()
                .any(|p| matches_pattern(p, profile_id))
    }

    /// Whether `[agent]` keeps any profile from agents.
    pub fn restricts(&self) -> bool {
        self.profiles.is_some() || !self.exclude_profiles.is_empty()
    }

    /// The compacted IAM scope-down policy JSON that applies to `profile_id`
    /// under `[agent]`, if any: the first matching `[[agent.aws_policies]]`
    /// rule.
    pub fn aws_policy_for(&self, profile_id: &str) -> anyhow::Result<Option<String>> {
        for (i, rule) in self.aws_policies.iter().enumerate() {
            if rule.profiles.iter().any(|p| matches_pattern(p, profile_id)) {
                let label = format!("agent.aws_policies[{i}]");
                if let Some(raw) = &rule.policy {
                    return Ok(Some(
                        compact_aws_policy(raw, &format!("{label}.policy"))
                            .map_err(|e| anyhow::anyhow!("{e}"))?,
                    ));
                }
                if let Some(path) = &rule.policy_file {
                    return Ok(Some(load_aws_policy_file(
                        path,
                        &format!("{label}.policy_file"),
                    )?));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        if let Some(ttl) = self.max_ttl
            && ttl < SignedDuration::from_mins(15)
        {
            return Err(
                "max_ttl: at least 15 minutes, the shortest session AWS hands out".to_string(),
            );
        }
        for (key, pattern) in self
            .profiles
            .iter()
            .flatten()
            .map(|p| ("profiles", p))
            .chain(
                self.exclude_profiles
                    .iter()
                    .map(|p| ("exclude_profiles", p)),
            )
        {
            check_pattern(pattern).map_err(|e| format!("{key}: {e}"))?;
        }
        for (i, rule) in self.aws_policies.iter().enumerate() {
            let label = format!("aws_policies[{i}]");
            if rule.profiles.is_empty() {
                return Err(format!("{label}.profiles must list at least one pattern"));
            }
            for pattern in &rule.profiles {
                check_pattern(pattern).map_err(|e| format!("{label}.profiles: {e}"))?;
            }
            match (&rule.policy, &rule.policy_file) {
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "{label}: set either policy or policy_file, not both"
                    ));
                }
                (None, None) => {
                    return Err(format!("{label}: set either policy or policy_file"));
                }
                (Some(raw), None) => {
                    compact_aws_policy(raw, &format!("{label}.policy"))?;
                }
                (None, Some(path)) => {
                    if path.trim().is_empty() {
                        return Err(format!("{label}.policy_file must not be empty"));
                    }
                    if !Path::new(path).is_absolute() && home_relative(path).is_none() {
                        return Err(format!(
                            "{label}.policy_file: '{path}' must be an absolute path or one under ~/, not relative to wherever fob runs"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// The local audit log, under `[audit]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append a line to `audit.jsonl` in the state directory for every
    /// credential handed out: when, which profile, which command, which
    /// agent, until when. Never the credentials.
    #[serde(default)]
    pub enabled: bool,
}

/// Fails unless some profile id could match `pattern`. An id is
/// `<integration>/<account>/<leaf>` with the account as [`slug`] writes it
/// ([`Profile::new`](crate::Profile::new)), and a rule that matches nothing
/// would be left out without a word: an `exclude_profiles` entry would keep
/// no profile from agents.
///
/// [`slug`]: crate::profile::slug
pub(crate) fn check_pattern(pattern: &str) -> Result<(), String> {
    let segments: Vec<&str> = pattern.split('/').collect();
    if segments.contains(&"") {
        return Err(format!(
            "'{pattern}' has an empty segment; write a profile id such as \"acme/prod/ReadOnly\""
        ));
    }
    let [integration, account, leaf] = segments[..] else {
        return Err(format!(
            "'{pattern}' can match no profile: an id has three segments, as in \"acme/prod/ReadOnly\", and `*` stays within one"
        ));
    };
    let made_of = |segment: &str, others: &str| {
        segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '*' || others.contains(c))
    };
    if !made_of(integration, "._-") || integration.starts_with('-') {
        return Err(format!(
            "'{pattern}' can match no profile: '{integration}' cannot be an integration name, which has only letters, digits, '.', '_' and '-'"
        ));
    }
    if !made_of(account, "._-")
        || account.contains(|c: char| c.is_ascii_uppercase())
        || account.starts_with('-')
        || account.ends_with('-')
    {
        return Err(format!(
            "'{pattern}' can match no profile: the account in an id has only lowercase letters, digits, '.', '_' and '-', with '-' at neither end, as in \"acme/prod-eu/ReadOnly\""
        ));
    }
    // What IAM allows in a role name; the other providers' are narrower.
    if !made_of(leaf, "+=,.@_-") {
        return Err(format!(
            "'{pattern}' can match no profile: the last segment of an id has only letters, digits and +=,.@_-"
        ));
    }
    Ok(())
}

/// Whether `id` matches `pattern`, in which `*` matches any run of characters
/// other than `/`: both have the same number of `/`-separated segments, and
/// each segment matches its pattern segment.
pub(crate) fn matches_pattern(pattern: &str, id: &str) -> bool {
    let (mut patterns, mut segments) = (pattern.split('/'), id.split('/'));
    loop {
        match (patterns.next(), segments.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) if matches_segment(p.as_bytes(), s.as_bytes()) => {}
            _ => return false,
        }
    }
}

/// Wildcard matching of one segment in at most `pattern × segment` steps,
/// never exponential: on a mismatch only the last `*` seen takes one more
/// character, since letting an earlier one take more cannot help. Comparing bytes is
/// the same as comparing characters, since `*` is ASCII and a literal never
/// starts inside another character's UTF-8 encoding.
pub(super) fn matches_segment(pattern: &[u8], segment: &[u8]) -> bool {
    let (mut p, mut s) = (0, 0);
    // The last `*` seen, and where in the segment its match ends.
    let mut star: Option<(usize, usize)> = None;
    while s < segment.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, s));
                p += 1;
            }
            Some(&c) if c == segment[s] => {
                p += 1;
                s += 1;
            }
            _ => match star {
                Some((star_p, star_s)) => {
                    star = Some((star_p, star_s + 1));
                    p = star_p + 1;
                    s = star_s + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn agent_profiles_match_patterns_within_segments() {
        let agent = |patterns: &[&str]| AgentConfig {
            profiles: Some(patterns.iter().map(|p| p.to_string()).collect()),
            ..AgentConfig::default()
        };
        assert!(AgentConfig::default().allows("acme/prod/Admin"));
        let dev = agent(&["acme/dev/*", "*/*/ReadOnly"]);
        assert!(dev.allows("acme/dev/Admin"));
        assert!(dev.allows("other/prod/ReadOnly"));
        assert!(!dev.allows("acme/prod/Admin"));
        assert!(!dev.allows("acme/dev"));
        // `*` stays within its segment.
        assert!(!agent(&["acme/*"]).allows("acme/dev/Admin"));
        assert!(agent(&["acme/*/*"]).allows("acme/dev/Admin"));
        assert!(agent(&["acme/d*v/Ad*"]).allows("acme/dev/Admin"));
        assert!(agent(&["acme/dév/*"]).allows("acme/dév/Admin"));
        assert!(!agent(&[]).allows("acme/dev/Admin"));
        assert!(agent(&["*"]).allows("x"));
        // Exclusions apply after `profiles`, and on their own.
        let excluding = |profiles: Option<&[&str]>, exclude: &[&str]| AgentConfig {
            profiles: profiles.map(|p| p.iter().map(|p| p.to_string()).collect()),
            exclude_profiles: exclude.iter().map(|p| p.to_string()).collect(),
            ..AgentConfig::default()
        };
        let no_root = excluding(None, &["*/*/root"]);
        assert!(no_root.restricts());
        assert!(no_root.allows("acme/dev/Admin"));
        assert!(!no_root.allows("acme/dev/root"));
        let dev_no_root = excluding(Some(&["acme/dev/*"]), &["acme/dev/root"]);
        assert!(dev_no_root.allows("acme/dev/Admin"));
        assert!(!dev_no_root.allows("acme/dev/root"));
        assert!(!dev_no_root.allows("acme/prod/Admin"));
        assert!(!AgentConfig::default().restricts());
        assert!(!agent(&["*"]).allows("x/y"));
        assert!(agent(&["a/**/c"]).allows("a//c"));
        assert!(agent(&["a/*b*/c"]).allows("a/abba/c"));
        assert!(!agent(&["a/*b*/c"]).allows("a/aaa/c"));
        assert!(!agent(&["a/b"]).allows("a/b/c"));
        assert!(!agent(&["a/b/c"]).allows("a/b"));
    }

    #[test]
    fn max_ttl_is_at_least_an_aws_session() {
        let config = |ttl: &str| {
            crate::Config::parse(&format!(
                "[agent]\nmax_ttl = \"{ttl}\"\nauto_revoke = true\n"
            ))
        };
        let parsed = config("15m").unwrap();
        assert_eq!(
            parsed.agent.max_ttl,
            Some(jiff::SignedDuration::from_mins(15))
        );
        assert!(parsed.agent.auto_revoke);
        let e = config("10m").unwrap_err().to_string();
        assert!(e.contains("at least 15 minutes"), "{e}");
    }

    /// A pattern with many `*`s against a long near-miss would take years
    /// with backtracking that tries every split.
    #[test]
    fn agent_patterns_never_backtrack_exponentially() {
        let pattern = format!("{}b/x", "*a".repeat(30));
        let id = format!("{}/x", "a".repeat(5000));
        let agent = AgentConfig {
            profiles: Some(vec![pattern.clone()]),
            ..AgentConfig::default()
        };
        let started = std::time::Instant::now();
        assert!(!agent.allows(&id));
        assert!(agent.allows(&format!("{}b/x", "a".repeat(5000))));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn agent_section_is_parsed_and_checked() {
        let config = Config::parse("[agent]\nprofiles = [\"acme/dev/*\"]\n").unwrap();
        assert!(config.agent.allows("acme/dev/Admin"));
        assert!(!config.agent.allows("acme/prod/Admin"));
        assert!(Config::parse("").unwrap().agent.profiles.is_none());
        let error = Config::parse("[agent]\nprofiles = [\"acme//x\"]\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("empty segment"), "{error}");
        assert!(Config::parse("[agent]\nother = 1\n").is_err());
    }

    #[test]
    fn patterns_no_profile_id_can_match_are_refused() {
        // Every place that takes profile ids or patterns.
        let places = [
            ("[agent]\nprofiles = [\"{}\"]\n", "[agent] profiles: "),
            (
                "[agent]\nexclude_profiles = [\"{}\"]\n",
                "[agent] exclude_profiles: ",
            ),
            (
                "[[agent.aws_policies]]\nprofiles = [\"{}\"]\npolicy = '{}'\n",
                "[agent] aws_policies[0].profiles: ",
            ),
            (
                "[[labels]]\nprofiles = [\"{}\"]\nenv = \"prod\"\n",
                "labels[0]: profiles: ",
            ),
            (
                "[browsers.b]\ntype = \"firefox\"\n[[browsers.b.containers]]\nprofiles = [\"{}\"]\ncolor = \"red\"\n",
                "browser 'b': containers[0].profiles: ",
            ),
            ("[directories]\n\"~/x\" = \"{}\"\n", "[directories] '~/x': "),
        ];
        for (config, place) in places {
            let parse = |pattern: &str| Config::parse(&config.replacen("{}", pattern, 1));
            for (pattern, reason) in [
                ("", "has an empty segment"),
                ("acme//Admin", "has an empty segment"),
                ("acme", "has three segments"),
                ("acme/prod", "has three segments"),
                ("acme/prod/ops/Admin", "has three segments"),
                ("acme/Prod/Admin", "lowercase"),
                ("acme/my prod/Admin", "lowercase"),
                ("acme/-prod/Admin", "'-' at neither end"),
                ("acme/prod-/Admin", "'-' at neither end"),
                ("acme/prod/Admin ", "the last segment"),
                ("acme/prod/Ädmin", "the last segment"),
                ("acme /prod/Admin", "an integration name"),
                ("-acme/prod/Admin", "an integration name"),
            ] {
                let error = parse(pattern).unwrap_err().to_string();
                assert!(
                    error.starts_with(place) && error.contains(reason),
                    "{place}{pattern}: {error}"
                );
            }
            assert!(parse("Acme_1/prod--1.eu_x/A+=,.@_-9").is_ok(), "{place}");
            // One directory has one default, so a pattern cannot name it.
            let wildcard = parse("*/p*d/*");
            if place.starts_with("[directories]") {
                let error = wildcard.unwrap_err().to_string();
                assert!(error.contains("one profile"), "{error}");
            } else {
                assert!(wildcard.is_ok(), "{place}");
            }
        }
    }

    #[test]
    fn a_policy_file_does_not_depend_on_the_working_directory() {
        let parse = |path: &str| {
            Config::parse(&format!(
                "[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\npolicy_file = '{path}'\n"
            ))
        };
        for path in [
            "policy.json",
            "./policy.json",
            "../policy.json",
            "~x/p.json",
        ] {
            let error = parse(path).unwrap_err().to_string();
            assert!(
                error.contains("aws_policies[0].policy_file") && error.contains("absolute path"),
                "{path}: {error}"
            );
        }
        assert!(parse("~/policy.json").is_ok());
        let absolute = std::env::temp_dir().join("policy.json");
        assert!(parse(absolute.to_str().unwrap()).is_ok());
    }

    #[test]
    fn agent_aws_policies_are_validated_and_matched_in_order() {
        let p_prod = r#"{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "s3:Get*", "Resource": "*" }] }"#;
        let p_default = r#"{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }] }"#;
        let config = Config::parse(&format!(
            r#"
            [[agent.aws_policies]]
            profiles = ["acme/prod/*"]
            policy = '''{p_prod}'''

            [[agent.aws_policies]]
            profiles = ["*/*/*"]
            policy = '''{p_default}'''
            "#
        ))
        .unwrap();
        assert_eq!(
            config.agent.aws_policy_for("acme/prod/Admin").unwrap(),
            Some(compact_aws_policy(p_prod, "test").unwrap())
        );
        assert_eq!(
            config.agent.aws_policy_for("acme/dev/Admin").unwrap(),
            Some(compact_aws_policy(p_default, "test").unwrap())
        );
        assert!(
            Config::parse(
                "[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\npolicy = '{}'\npolicy_file = 'p.json'\n"
            )
            .is_err()
        );
        assert!(Config::parse("[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\n").is_err());
        assert!(
            Config::parse("[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\npolicy = 'not-json'\n")
                .is_err()
        );
        assert!(
            Config::parse("[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\npolicy = '[]'\n")
                .is_err()
        );
        assert!(Config::parse("[[agent.aws_policies]]\nprofiles = []\npolicy = '{}'\n").is_err());
        let huge = format!(r#"{{"Statement":"{}"}}"#, "x".repeat(2050));
        assert!(compact_aws_policy(&huge, "aws_policies[0].policy").is_err());
    }

    #[test]
    fn compact_aws_policy_canonicalizes_and_rejects_duplicates_and_invalid_chars() {
        // Keys are sorted deterministically regardless of input order.
        let a = compact_aws_policy(
            r#"{ "Statement": [{ "Resource": "*", "Effect": "Allow", "Action": "s3:Get*" }], "Version": "2012-10-17" }"#,
            "p",
        )
        .unwrap();
        let b = compact_aws_policy(
            r#"{"Version":"2012-10-17","Statement":[{"Action":"s3:Get*","Effect":"Allow","Resource":"*"}]}"#,
            "p",
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            a,
            r#"{"Statement":[{"Action":"s3:Get*","Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}"#
        );
        let digest = aws_policy_short_digest(&a);
        assert_eq!(digest.len(), 16);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(digest, aws_policy_short_digest(&b));

        // Duplicate keys at root and nested paths are rejected without quoting values.
        let dup_root = compact_aws_policy(
            r#"{"Version":"2012-10-17","Version":"secret-value"}"#,
            "test",
        )
        .unwrap_err();
        assert!(
            dup_root.contains(r#"repeats the key "Version""#),
            "{dup_root}"
        );
        assert!(!dup_root.contains("secret-value"), "{dup_root}");

        let dup_nested = compact_aws_policy(
            r#"{"Statement":[{"Effect":"Allow","Effect":"Deny"}]}"#,
            "test",
        )
        .unwrap_err();
        assert!(
            dup_nested.contains(r#"repeats the key "Effect" in Statement[0]"#),
            "{dup_nested}"
        );
        assert!(!dup_nested.contains("Deny"), "{dup_nested}");

        // Keys are shown on one line and cut short, wherever they are.
        let long = "k".repeat(5000);
        for policy in [
            r#"{"a\nb":{"c":"🚀"}}"#.to_string(),
            r#"{"a\nb":{"c":1,"c":2}}"#.to_string(),
            format!(r#"{{"{long}":"🚀"}}"#),
            format!(r#"{{"{long}":1,"{long}":2}}"#),
            format!("{}\"🚀\"{}", r#"{"key":"#.repeat(100), "}".repeat(100)),
        ] {
            let error = compact_aws_policy(&policy, "test").unwrap_err();
            assert!(
                !error.contains('\n') && error.chars().count() < 400,
                "{error}"
            );
        }

        // Characters outside U+0020..=U+00FF (besides tab/LF/CR) are rejected without quoting values.
        let bad_char = compact_aws_policy(
            r#"{"Statement":[{"Sid":"héllo🚀","Effect":"Allow"}]}"#,
            "test",
        )
        .unwrap_err();
        assert!(
            bad_char.contains("outside U+0020 to U+00FF in Statement[0].Sid"),
            "{bad_char}"
        );
        assert!(!bad_char.contains("🚀"), "{bad_char}");

        // Control chars other than tab/LF/CR are also rejected.
        let bad_ctrl = compact_aws_policy(r#"{"Sid":"\u0007"}"#, "test").unwrap_err();
        assert!(
            bad_ctrl.contains("outside U+0020 to U+00FF in Sid"),
            "{bad_ctrl}"
        );

        // Tab, LF, CR, and Latin-1 up to U+00FF are permitted.
        assert!(compact_aws_policy(r#"{"Sid":"ok\t\n\r\u00ff"}"#, "test").is_ok());

        // Debug redacts inline policy contents to the canonical digest.
        let rule = AgentAwsPolicy {
            profiles: vec!["acme/*/*".into()],
            policy: Some(a.clone()),
            policy_file: None,
        };
        let debug = format!("{rule:?}");
        assert!(debug.contains(&format!("sha256:{digest}")), "{debug}");
        assert!(!debug.contains("s3:Get*"), "{debug}");
    }
}
