//! `[agent]`: what commands run by a coding agent may use.

use jiff::SignedDuration;
use serde::Deserialize;

use super::opt_duration;

/// AWS STS `GetScopedCredentials` accepts a `Policy` of at most 2,048
/// characters.
pub const MAX_AWS_SCOPE_POLICY_BYTES: usize = 2_048;

/// Parses and compacts an IAM scope-down policy JSON document, checking that
/// it is a JSON object and fits within AWS's 2,048-character `Policy` limit.
pub fn compact_aws_policy(raw: &str, label: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("{label}: not valid JSON: {e}"))?;
    if !value.is_object() {
        return Err(format!("{label}: IAM policy must be a JSON object"));
    }
    let compact =
        serde_json::to_string(&value).map_err(|e| format!("{label}: serialising policy: {e}"))?;
    if compact.len() > MAX_AWS_SCOPE_POLICY_BYTES {
        return Err(format!(
            "{label}: compacted policy is {} bytes, over STS GetScopedCredentials' {MAX_AWS_SCOPE_POLICY_BYTES}-byte limit",
            compact.len()
        ));
    }
    Ok(compact)
}

/// Reads an IAM scope-down policy file (`~/` expanded) and compacts it.
pub fn load_aws_policy_file(path: &str, label: &str) -> anyhow::Result<String> {
    let expanded = expand_tilde(path)?;
    let raw = std::fs::read_to_string(&expanded)
        .map_err(|e| anyhow::anyhow!("{label}: reading {}: {e}", expanded.display()))?;
    compact_aws_policy(&raw, label).map_err(|e| anyhow::anyhow!("{e}"))
}

fn expand_tilde(path: &str) -> anyhow::Result<std::path::PathBuf> {
    let rest = path
        .strip_prefix("~/")
        .or_else(|| cfg!(windows).then(|| path.strip_prefix("~\\")).flatten());
    match rest {
        Some(rest) => {
            let home = std::env::home_dir()
                .ok_or_else(|| anyhow::anyhow!("cannot expand '{path}': home directory unknown"))?;
            Ok(home.join(rest))
        }
        None => Ok(std::path::PathBuf::from(path)),
    }
}

/// A per-profile AWS scope-down policy rule under `[[agent.aws_policies]]`.
/// The first matching entry wins.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AgentAwsPolicy {
    /// Profile id patterns this policy applies to (same syntax as
    /// `[agent] profiles`, e.g. `"acme/prod/*"`).
    pub profiles: Vec<String>,
    /// Inline IAM scope-down policy JSON passed to STS `GetScopedCredentials`
    /// (at most 2,048 characters compacted).
    #[serde(default)]
    pub policy: Option<String>,
    /// Path to an IAM scope-down policy JSON file (`~/` expanded).
    #[serde(default)]
    pub policy_file: Option<String>,
}

/// Limits on what a coding agent can get, under `[agent]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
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
    #[cfg_attr(test, schemars(with = "Option<String>"))]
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
    /// Inline IAM scope-down policy JSON passed to STS `GetScopedCredentials`
    /// for AWS profiles used by an agent (at most 2,048 characters compacted).
    /// Mutually exclusive with `aws_policy_file`.
    #[serde(default)]
    pub aws_policy: Option<String>,
    /// Path to an IAM scope-down policy JSON file (`~/` expanded) passed to
    /// STS `GetScopedCredentials` for AWS profiles used by an agent. Mutually
    /// exclusive with `aws_policy`.
    #[serde(default)]
    pub aws_policy_file: Option<String>,
    /// Per-profile AWS scope-down policies; the first matching entry wins,
    /// falling back to `aws_policy` / `aws_policy_file`.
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
    /// rule, else `[agent] aws_policy` / `aws_policy_file`.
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
        if let Some(raw) = &self.aws_policy {
            return Ok(Some(
                compact_aws_policy(raw, "agent.aws_policy").map_err(|e| anyhow::anyhow!("{e}"))?,
            ));
        }
        if let Some(path) = &self.aws_policy_file {
            return Ok(Some(load_aws_policy_file(path, "agent.aws_policy_file")?));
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
            if pattern.is_empty() || pattern.split('/').any(str::is_empty) {
                return Err(format!(
                    "{key}: '{pattern}' has an empty segment; write a profile id such as \"acme/dev/*\""
                ));
            }
        }
        if self.aws_policy.is_some() && self.aws_policy_file.is_some() {
            return Err("set either aws_policy or aws_policy_file, not both".to_string());
        }
        if let Some(raw) = &self.aws_policy {
            compact_aws_policy(raw, "aws_policy")?;
        }
        if let Some(path) = &self.aws_policy_file
            && path.trim().is_empty()
        {
            return Err("aws_policy_file must not be empty".to_string());
        }
        for (i, rule) in self.aws_policies.iter().enumerate() {
            let label = format!("aws_policies[{i}]");
            if rule.profiles.is_empty() {
                return Err(format!("{label}.profiles must list at least one pattern"));
            }
            for pattern in &rule.profiles {
                if pattern.is_empty() || pattern.split('/').any(str::is_empty) {
                    return Err(format!(
                        "{label}.profiles: '{pattern}' has an empty segment; write a profile id such as \"acme/prod/*\""
                    ));
                }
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
                }
            }
        }
        Ok(())
    }
}

/// The local audit log, under `[audit]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append a line to `audit.jsonl` in the state directory for every
    /// credential handed out: when, which profile, which command, which
    /// agent, until when. Never the credentials.
    #[serde(default)]
    pub enabled: bool,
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
fn matches_segment(pattern: &[u8], segment: &[u8]) -> bool {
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
    fn agent_aws_policies_are_validated_and_matched_in_order() {
        let p_prod = r#"{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "s3:Get*", "Resource": "*" }] }"#;
        let p_default = r#"{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }] }"#;
        let config = Config::parse(&format!(
            r#"
            [agent]
            aws_policy = '''{p_default}'''

            [[agent.aws_policies]]
            profiles = ["acme/prod/*"]
            policy = '''{p_prod}'''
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
        assert!(Config::parse("[agent]\naws_policy = '{}'\naws_policy_file = 'p.json'\n").is_err());
        assert!(Config::parse("[agent]\naws_policy = 'not-json'\n").is_err());
        assert!(Config::parse("[agent]\naws_policy = '[]'\n").is_err());
        let huge = format!(r#"{{"Statement":"{}"}}"#, "x".repeat(2050));
        assert!(compact_aws_policy(&huge, "aws_policy").is_err());
    }
}
