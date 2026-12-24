//! Profiles: concrete identities discovered from integrations, such as one
//! AWS role in one account, or one Cloudflare token template in one account.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::labels;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// `<integration>/<account>/<role or template>`, e.g. `acme/prod/AdministratorAccess`.
    pub id: String,
    pub integration: String,
    #[serde(flatten)]
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Target {
    Aws {
        account_id: String,
        account_name: String,
        role_name: String,
    },
    Cloudflare {
        account_id: String,
        account_name: String,
        template: String,
    },
    Token {},
    /// What a `command` integration's program prints; `aws` when it prints
    /// the AWS `credential_process` format.
    Command {
        #[serde(default)]
        aws: bool,
    },
    /// A role assumed from an Identity Center role; details live in the
    /// integration's `chained` table under `label`.
    AwsChained {
        label: String,
        /// The account of the assumed role, for searching by account ID.
        account_id: String,
    },
    /// A role in another AWS partition, reached with a web identity token
    /// from an Identity Center role; details live in the integration's
    /// `cross_partition` table under `label`.
    AwsCrossPartition {
        label: String,
        /// The account of the destination role, from its ARN.
        account_id: String,
    },
    /// An IAM user's own session, from STS `GetSessionToken`.
    AwsIamSession {
        account_id: String,
    },
    /// A console identity signed in through AWS Sign-In (`aws login`).
    AwsLogin {
        account_id: String,
    },
    /// A role assumed with a console sign-in's credentials; details live in
    /// the `aws-login` integration's `roles` table under `label`.
    AwsLoginRole {
        label: String,
        account_id: String,
    },
    /// A role assumed with an IAM user's session; details live in the
    /// integration's `roles` table under `label`.
    AwsIamRole {
        label: String,
        account_id: String,
    },
    /// The signed-in Google account, working in a project.
    Gcp {
        project_id: String,
        project_name: String,
    },
    /// The signed-in Entra ID account, working in a subscription.
    Azure {
        subscription_id: String,
        subscription_name: String,
        tenant_id: String,
    },
    /// A service account the Google account impersonates; details live in
    /// the integration's `service_accounts` table under `label`.
    GcpServiceAccount {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_id: Option<String>,
    },
    /// A GitHub account: its login, and the organisations it belongs to as
    /// of the last sync, which the `gh` shim picks the account by.
    #[serde(rename = "github")]
    GitHub {
        login: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        orgs: Vec<String>,
    },
}

impl Target {
    /// The provider account this profile acts in, when it has one.
    pub fn account_id(&self) -> Option<&str> {
        match self {
            Target::Aws { account_id, .. } | Target::Cloudflare { account_id, .. } => {
                Some(account_id)
            }
            Target::AwsIamSession { account_id }
            | Target::AwsLogin { account_id }
            | Target::AwsCrossPartition { account_id, .. }
            | Target::AwsChained { account_id, .. }
            | Target::AwsIamRole { account_id, .. }
            | Target::AwsLoginRole { account_id, .. } => Some(account_id),
            Target::Gcp { project_id, .. } => Some(project_id),
            Target::Azure {
                subscription_id, ..
            } => Some(subscription_id),
            Target::GcpServiceAccount { project_id, .. } => project_id.as_deref(),
            Target::GitHub { login, .. } => Some(login),
            Target::Token {} | Target::Command { .. } => None,
        }
    }

    /// Whether these are AWS credentials (exported as `AWS_*` variables).
    pub fn is_aws(&self) -> bool {
        matches!(
            self,
            Target::Aws { .. }
                | Target::AwsChained { .. }
                | Target::AwsCrossPartition { .. }
                | Target::AwsIamSession { .. }
                | Target::AwsIamRole { .. }
                | Target::AwsLogin { .. }
                | Target::AwsLoginRole { .. }
                | Target::Command { aws: true }
        )
    }
}

impl Profile {
    pub fn new(integration: &str, account_name: &str, leaf: &str, target: Target) -> Self {
        // Patterns in the config are refused unless they have three segments.
        debug_assert!(!leaf.contains('/'), "{leaf} would add a segment");
        Self {
            id: format!("{integration}/{}/{leaf}", slug(account_name)),
            integration: integration.to_string(),
            target,
        }
    }
}

/// Lowercases and replaces anything outside `[a-z0-9._-]` with `-`, so account
/// names like "Acme Prod (EU)" become typeable ids like `acme-prod-eu`.
pub fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Keeps accounts whose names slug alike apart: when one account segment
/// (the slug of a name) belongs to two or more distinct accounts, every
/// profile of those accounts gets `<slug>-<account id>` as its segment, so
/// all of one account's profiles move together and keep one prefix.
/// `account` gives a profile's account name and ID, or `None` for a profile
/// it does not apply to. Accounts with a name of their own keep their ids.
///
/// AWS accounts (account ID), Azure subscriptions (subscription ID) and
/// Cloudflare accounts (account ID) go through it.
pub fn disambiguate_accounts(
    profiles: &mut [Profile],
    account: impl Fn(&Target) -> Option<(&str, &str)>,
) {
    let mut ids_per_slug: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for p in profiles.iter() {
        if let Some((name, id)) = account(&p.target) {
            ids_per_slug
                .entry(slug(name))
                .or_default()
                .insert(id.to_string());
        }
    }
    for p in profiles.iter_mut() {
        let Some((name, id)) = account(&p.target) else {
            continue;
        };
        let segment = slug(name);
        if ids_per_slug[&segment].len() < 2 {
            continue;
        }
        let leaf = p.id.splitn(3, '/').nth(2).unwrap_or_default().to_string();
        p.id = format!("{}/{segment}-{}/{leaf}", p.integration, slug(id));
    }
}

/// Fails when two profiles of an integration still have the same id after
/// discovery: they would share cached credentials and overwrite each other
/// in `profiles.json`.
pub fn check_unique_ids(integration: &str, profiles: &[Profile]) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for p in profiles {
        if !seen.insert(p.id.as_str()) {
            anyhow::bail!(
                "two profiles of '{integration}' would both be {}; rename one of the accounts or \
                 configured roles behind them",
                p.id
            );
        }
    }
    Ok(())
}

/// Profiles discovered by `sync`, kept on disk per integration. Contains no
/// secrets.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileCache {
    /// Counts the changes written to the file.
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    pub integrations: BTreeMap<String, SyncedProfiles>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncedProfiles {
    pub synced_at: Timestamp,
    /// The change to the file that wrote this, set by
    /// [`ProfileCache::update`].
    #[serde(default)]
    pub revision: u64,
    /// [`Integration::source`](crate::Integration::source) as it was then;
    /// files written before 0.29 have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The config file the integration was in, as several can share a state
    /// directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<PathBuf>,
    pub profiles: Vec<Profile>,
}

impl SyncedProfiles {
    /// `profiles`, discovered just now.
    pub fn now(profiles: Vec<Profile>) -> Self {
        Self {
            synced_at: Timestamp::now(),
            revision: 0,
            source: None,
            config_file: None,
            profiles,
        }
    }

    /// Notes that they came from `integration` of `config_file`.
    pub fn of(mut self, integration: &crate::Integration, config_file: &Path) -> Self {
        self.source = Some(integration.source());
        self.config_file = Some(config_file.to_path_buf());
        self
    }
}

/// What [`ProfileCache::update`] did.
pub struct Update<T> {
    /// The file before and after the change. Both include what other
    /// commands wrote since this one read it.
    pub before: ProfileCache,
    pub after: ProfileCache,
    /// What the change returned.
    pub value: T,
}

/// How long to wait for another command to read and write the file.
const UPDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl ProfileCache {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::read(path)?
    }

    /// Reads the file. The inner error is of one that can be read but makes
    /// no sense.
    fn read(path: &Path) -> anyhow::Result<anyhow::Result<Self>> {
        match crate::files::retry_busy(|| std::fs::read_to_string(path)) {
            Ok(text) => Ok(crate::redact::from_json(&text).with_context(|| {
                format!("parsing {}; delete it and run `fob sync`", path.display())
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ok(Self::default())),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Changes the file as it is now, not as this command read it earlier,
    /// so commands running at the same time keep each other's changes.
    /// `change` runs under a lock every omnifob process takes: it must not
    /// wait for a provider, the keychain or a person. A damaged file starts
    /// over, and one that stays as it was is not written.
    pub fn update<T>(
        path: &Path,
        change: impl FnOnce(&mut Self) -> T,
    ) -> anyhow::Result<Update<T>> {
        Self::update_within(UPDATE_TIMEOUT, path, change)
    }

    fn update_within<T>(
        timeout: std::time::Duration,
        path: &Path,
        change: impl FnOnce(&mut Self) -> T,
    ) -> anyhow::Result<Update<T>> {
        let _lock = crate::store::try_lock_blocking("profiles", timeout)?.ok_or_else(|| {
            crate::Coded::new(
                crate::Code::Busy,
                format!(
                    "another command has been writing {} for {} s; try again",
                    path.display(),
                    timeout.as_secs()
                ),
            )
        })?;
        let before = Self::read(path)?.unwrap_or_else(|e| {
            tracing::debug!("starting over from no profiles: {e:#}");
            Self::default()
        });
        let mut after = before.clone();
        let value = change(&mut after);
        if after != before {
            after.revision = before.revision.checked_add(1).with_context(|| {
                format!(
                    "revision limit reached in {}; rebuild the profile cache",
                    path.display()
                )
            })?;
            for (name, synced) in &mut after.integrations {
                if before.integrations.get(name) != Some(synced) {
                    synced.revision = after.revision;
                }
            }
            crate::files::write_private(path, serde_json::to_string_pretty(&after)?)?;
        }
        Ok(Update {
            before,
            after,
            value,
        })
    }

    /// The revision of an integration's profiles: what a discovery notes
    /// when it starts, for [`Self::publish`].
    pub fn revision_of(&self, integration: &str) -> Option<u64> {
        self.integrations.get(integration).map(|s| s.revision)
    }

    /// Puts in what a discovery that started at revision `since` found;
    /// `false` when another command has written other profiles since. Either
    /// may be the newer one, so the caller discovers again.
    pub fn publish(
        &mut self,
        integration: &str,
        since: Option<u64>,
        found: SyncedProfiles,
    ) -> bool {
        match self.integrations.get(integration) {
            current if current.map(|s| s.revision) == since => {
                self.integrations.insert(integration.to_string(), found);
                true
            }
            Some(current) => current.profiles == found.profiles && current.source == found.source,
            None => false,
        }
    }

    /// Drops the integrations that the config, read from `config_file`, no
    /// longer has. Those that came from another config file stay for as long
    /// as that file may still exist. A failed lookup cannot establish removal.
    pub fn prune(&mut self, config: &crate::Config, config_file: &Path) {
        self.integrations.retain(|name, synced| {
            config.integrations.contains_key(name)
                || synced
                    .config_file
                    .as_deref()
                    .is_some_and(|other| other != config_file && other.try_exists().unwrap_or(true))
        });
    }

    /// Moves an integration's discovered profiles to a new name, rewriting
    /// their ids (`old/...` becomes `new/...`).
    pub fn rename_integration(&mut self, old: &str, new: &str) {
        let Some(mut synced) = self.integrations.remove(old) else {
            return;
        };
        for p in &mut synced.profiles {
            p.integration = new.to_string();
            if let Some(rest) = p.id.strip_prefix(&format!("{old}/")) {
                p.id = format!("{new}/{rest}");
            }
        }
        self.integrations.insert(new.to_string(), synced);
    }

    pub fn all(&self) -> impl Iterator<Item = &Profile> {
        self.integrations.values().flat_map(|s| s.profiles.iter())
    }

    /// Finds profiles matching `query`: an exact id wins; otherwise every
    /// profile whose id, or account ID, contains all whitespace- or
    /// `/`-separated words of the query, case-insensitively. When some
    /// profiles match better, only those are returned: a word equal to a
    /// whole id segment or the account ID beats one equal to a word inside a
    /// segment (`dev` in `acme-dev`), which beats one starting a segment or a
    /// word, which beats one found anywhere. So `acme/test` picks
    /// `acme/test/...` over `acme2/test/...`, `cs dev` picks `org-cs-dev` over
    /// `org-brdcst-dev`, and `123456789012 admin` finds that account's admin
    /// role.
    ///
    /// ```
    /// use omnifob_core::profile::{ProfileCache, SyncedProfiles};
    /// use omnifob_core::{Profile, Target};
    ///
    /// let role = |account: &str, id: &str, role: &str| {
    ///     let target = Target::Aws {
    ///         account_id: id.into(),
    ///         account_name: account.into(),
    ///         role_name: role.into(),
    ///     };
    ///     Profile::new("acme", account, role, target)
    /// };
    /// let mut cache = ProfileCache::default();
    /// cache.integrations.insert(
    ///     "acme".into(),
    ///     SyncedProfiles::now(vec![
    ///         role("dev", "111111111111", "Admin"),
    ///         role("prod", "222222222222", "Admin"),
    ///         role("prod", "222222222222", "ReadOnly"),
    ///     ]),
    /// );
    /// let ids = |query| -> Vec<&str> {
    ///     cache.find(query).iter().map(|p| p.id.as_str()).collect()
    /// };
    /// assert_eq!(ids("prod admin"), ["acme/prod/Admin"]);
    /// assert_eq!(ids("222222222222"), ["acme/prod/Admin", "acme/prod/ReadOnly"]);
    /// assert_eq!(ids("acme/dev/Admin"), ["acme/dev/Admin"]);
    /// ```
    pub fn find(&self, query: &str) -> Vec<&Profile> {
        if let Some(exact) = self.all().find(|p| p.id == query) {
            return vec![exact];
        }
        let words: Vec<String> = query
            .split(|c: char| c.is_whitespace() || c == '/')
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        // A query of nothing but spaces or slashes names no profile, rather
        // than every one.
        if words.is_empty() {
            return Vec::new();
        }
        let scored: Vec<(u8, &Profile)> = self
            .all()
            .filter_map(|p| match_quality(p, &words).map(|q| (q, p)))
            .collect();
        let best = scored.iter().map(|(q, _)| *q).min();
        scored
            .into_iter()
            .filter(|(q, _)| Some(*q) == best)
            .map(|(_, p)| p)
            .collect()
    }
}

/// How well `words` match a profile, by the worst-matching word: 0 when
/// every word is a whole id segment (or the account ID), 1 when every word
/// is at least a whole word of a segment (`dev` in `acme-cs-dev`, `read` in
/// `ReadOnly`), 2 when every word at least starts a segment or one of its
/// words (`admin` in `AdministratorAccess`), 3 when every word appears
/// somewhere (`cs-dev`, or `cs` inside `brdcst`), `None` when some word does
/// not appear.
///
/// A whole word ranks above a prefix so that `dev` finds `acme-cs-dev/ReadOnly`
/// rather than only `acme-cs-prod/Developer`.
fn match_quality(profile: &Profile, words: &[String]) -> Option<u8> {
    let mut raw: Vec<&str> = profile.id.split('/').collect();
    if let Some(account) = profile.target.account_id() {
        raw.push(account);
    }
    let segments: Vec<String> = raw.iter().map(|s| s.to_lowercase()).collect();
    // Split before lowercasing, so `ReadOnly` gives `read only`.
    let segment_words: Vec<String> = raw.iter().flat_map(|s| labels::words(s)).collect();
    let id = segments.join("/");
    words
        .iter()
        .map(|w| {
            let w = w.as_str();
            if segments.iter().any(|s| s == w) {
                Some(0)
            } else if segment_words.iter().any(|s| s == w) {
                Some(1)
            } else if segments
                .iter()
                .chain(&segment_words)
                .any(|s| s.starts_with(w))
            {
                Some(2)
            } else if id.contains(w) {
                Some(3)
            } else {
                None
            }
        })
        .try_fold(0, |worst, q| q.map(|q| worst.max(q)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aws(integration: &str, account: &str, role: &str) -> Profile {
        Profile::new(
            integration,
            account,
            role,
            Target::Aws {
                account_id: "123456789012".into(),
                account_name: account.into(),
                role_name: role.into(),
            },
        )
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Acme Prod (EU)"), "acme-prod-eu");
        assert_eq!(slug("already-fine_1.2"), "already-fine_1.2");
        assert_eq!(slug("  !!  "), "unnamed");
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("omnifob-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("profiles.json")
    }

    #[cfg(unix)]
    #[test]
    fn pruning_distinguishes_a_missing_config_from_a_failed_lookup() {
        let config = scratch("prune");
        let other = config.with_file_name("other.toml");
        // Even a privileged process cannot resolve a symlink loop.
        std::os::unix::fs::symlink(&other, &other).unwrap();
        let mut cache = ProfileCache::default();
        let mut found = SyncedProfiles::now(vec![aws("work", "Prod", "Admin")]);
        found.config_file = Some(other.clone());
        assert!(cache.publish("work", None, found));
        cache.prune(&crate::Config::default(), &config);
        assert!(cache.integrations.contains_key("work"));

        std::fs::remove_file(other).unwrap();
        cache.prune(&crate::Config::default(), &config);
        assert!(cache.integrations.is_empty());
        std::fs::remove_dir_all(config.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_exhausted_revision_leaves_the_cache_intact() {
        let file = scratch("revision-limit");
        let _cx = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build()
            .enter();
        let original = ProfileCache {
            revision: u64::MAX,
            ..Default::default()
        };
        std::fs::write(&file, serde_json::to_vec(&original).unwrap()).unwrap();
        let result = ProfileCache::update(&file, |cache| {
            cache.publish("acme", None, SyncedProfiles::now(Vec::new()))
        });
        assert!(result.is_err());
        assert_eq!(ProfileCache::load(&file).unwrap(), original);
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn changes_made_at_the_same_time_are_all_kept() {
        let file = scratch("updates");
        let context = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build();
        // Whether changes merge does not depend on how long a command waits,
        // which a slow disk with a sync per write can exceed.
        let patient = std::time::Duration::from_secs(120);
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let (file, start, context) = (&file, &start, context.clone());
                scope.spawn(move || {
                    let _cx = context.enter();
                    start.wait();
                    for i in 0..10 {
                        let name = format!("i{thread}-{i}");
                        let found = SyncedProfiles::now(vec![aws(&name, "Prod", "Admin")]);
                        ProfileCache::update_within(patient, file, |c| {
                            assert!(c.publish(&name, None, found));
                        })
                        .unwrap();
                    }
                });
            }
        });
        let cache = ProfileCache::load(&file).unwrap();
        assert_eq!((cache.integrations.len(), cache.revision), (40, 40));
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn profiles_another_command_is_writing_are_left_alone() {
        let file = scratch("busy");
        let _cx = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build()
            .enter();
        let _lock = crate::store::try_lock_blocking("profiles", std::time::Duration::ZERO)
            .unwrap()
            .unwrap();
        let update = ProfileCache::update_within(std::time::Duration::ZERO, &file, |_| {
            panic!("lock was bypassed")
        });
        let error = update.map(|_| ()).unwrap_err();
        assert_eq!(crate::classify(&error).0, crate::Code::Busy);
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn only_a_discovery_nobody_outran_is_published() {
        let file = scratch("publish");
        let _cx = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build()
            .enter();
        let found = |account: &str| SyncedProfiles::now(vec![aws("acme", account, "Admin")]);
        let publish = |since, account: &str| {
            ProfileCache::update(&file, |c| c.publish("acme", since, found(account))).unwrap()
        };
        let first = publish(None, "One");
        let since = first.after.revision_of("acme");
        assert!(first.value && since.is_some());
        let second = publish(since, "Two");
        assert!(second.value);
        assert_eq!(second.before, first.after);
        // Started before the second, finished after it.
        let late = publish(since, "One");
        assert!(!late.value);
        assert_eq!(late.after, second.after);
        assert!(
            publish(since, "Two").value,
            "the same result is no conflict"
        );
        assert_eq!(ProfileCache::load(&file).unwrap(), second.after);
        // Gone and back again is a change too.
        let since = second.after.revision_of("acme");
        ProfileCache::update(&file, |c| c.rename_integration("acme", "other")).unwrap();
        assert!(!publish(since, "One").value);
        assert!(publish(None, "One").value);
        assert!(!publish(since, "Two").value);

        // A damaged file starts over; what cannot be read is left alone.
        std::fs::write(&file, "{").unwrap();
        assert!(ProfileCache::load(&file).is_err());
        assert!(publish(None, "One").value);
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(ProfileCache::update(&file, |_| ()).is_err());
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn find_prefers_exact_then_all_words() {
        let mut cache = ProfileCache::default();
        cache.integrations.insert(
            "acme".into(),
            SyncedProfiles {
                synced_at: Timestamp::UNIX_EPOCH,
                revision: 0,
                source: None,
                config_file: None,
                profiles: vec![
                    aws("acme", "Prod", "AdministratorAccess"),
                    aws("acme", "Prod", "ReadOnly"),
                    aws("acme", "Staging", "AdministratorAccess"),
                ],
            },
        );

        assert_eq!(cache.find("acme/prod/ReadOnly").len(), 1);
        assert_eq!(cache.find("prod admin").len(), 1);
        assert_eq!(
            cache.find("prod admin")[0].id,
            "acme/prod/AdministratorAccess"
        );
        assert_eq!(cache.find("admin").len(), 2);
        assert!(cache.find("dev").is_empty());
        // Nothing but separators names no profile.
        for nothing in ["", "   ", "/", " / "] {
            assert!(cache.find(nothing).is_empty(), "{nothing:?}");
        }
    }

    #[test]
    fn find_ranks_whole_words_inside_segments() {
        let mut cache = ProfileCache::default();
        cache.integrations.insert(
            "org".into(),
            SyncedProfiles {
                synced_at: Timestamp::UNIX_EPOCH,
                revision: 0,
                source: None,
                config_file: None,
                profiles: vec![
                    aws("org", "org-brdcst-cs-dev", "ReadOnly"),
                    aws("org", "org-brdcst-ac-dev", "ReadOnly"),
                    aws("org", "org-brdcst-cs-prod", "Developer"),
                    aws("org", "org-brdcst-cs-prod", "RoleAdmin"),
                    aws("org", "dev-tools", "ReadOnly"),
                ],
            },
        );
        let ids = |q: &str| {
            let mut ids: Vec<String> = cache.find(q).iter().map(|p| p.id.clone()).collect();
            ids.sort();
            ids
        };
        // `cs` inside `brdcst` is only a substring; the account word wins.
        assert_eq!(ids("cs dev"), ["org/org-brdcst-cs-dev/ReadOnly"]);
        // A whole word beats a prefix: `dev` is not narrowed to `Developer`.
        assert_eq!(
            ids("dev"),
            [
                "org/dev-tools/ReadOnly",
                "org/org-brdcst-ac-dev/ReadOnly",
                "org/org-brdcst-cs-dev/ReadOnly",
            ]
        );
        // Words come from case changes too, so `read` is a word of `ReadOnly`.
        assert_eq!(ids("prod read").len(), 0);
        assert_eq!(ids("dev read").len(), 3);
        // A word prefix beats a substring: `adm` starts `Admin` in `RoleAdmin`
        // and appears in no other id.
        assert_eq!(ids("adm"), ["org/org-brdcst-cs-prod/RoleAdmin"]);
        assert_eq!(ids("onl").len(), 3, "`onl` starts `Only`");
        // A query word with a hyphen stays one word, matched as text.
        assert_eq!(ids("cs-dev"), ["org/org-brdcst-cs-dev/ReadOnly"]);
    }

    #[test]
    fn find_by_account_id() {
        let role = |account: &str, id: &str, role: &str| {
            Profile::new(
                "acme",
                account,
                role,
                Target::Aws {
                    account_id: id.into(),
                    account_name: account.into(),
                    role_name: role.into(),
                },
            )
        };
        let mut cache = ProfileCache::default();
        cache.integrations.insert(
            "acme".into(),
            SyncedProfiles {
                synced_at: Timestamp::UNIX_EPOCH,
                revision: 0,
                source: None,
                config_file: None,
                profiles: vec![
                    role("prod", "111122223333", "Admin"),
                    role("prod", "111122223333", "ReadOnly"),
                    role("dev", "444455556666", "Admin"),
                    Profile::new(
                        "acme",
                        "deploy",
                        "Deploy",
                        Target::AwsChained {
                            label: "deploy".into(),
                            account_id: "777788889999".into(),
                        },
                    ),
                ],
            },
        );
        let ids = |q: &str| {
            cache
                .find(q)
                .iter()
                .map(|p| p.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("111122223333 admin"), ["acme/prod/Admin"]);
        assert_eq!(ids("111122223333").len(), 2);
        assert_eq!(ids("4444"), ["acme/dev/Admin"], "an ID prefix works too");
        assert_eq!(
            ids("777788889999"),
            ["acme/deploy/Deploy"],
            "chained roles too"
        );
        assert!(ids("999999999999").is_empty());
    }

    #[test]
    fn find_by_mixed_case_account_id() {
        let mut cache = ProfileCache::default();
        cache.integrations.insert(
            "az".into(),
            SyncedProfiles {
                synced_at: Timestamp::UNIX_EPOCH,
                revision: 0,
                source: None,
                config_file: None,
                profiles: vec![Profile::new(
                    "az",
                    "Prod",
                    "sub",
                    Target::Azure {
                        subscription_id: "ABCDEF12-0000-0000-0000-000000000000".into(),
                        subscription_name: "Prod".into(),
                        tenant_id: "t".into(),
                    },
                )],
            },
        );
        assert_eq!(cache.find("abcdef12").len(), 1);
        assert_eq!(cache.find("ABCDEF12-0000-0000-0000-000000000000").len(), 1);
    }

    #[test]
    fn find_prefers_whole_segments_over_prefixes() {
        let mut cache = ProfileCache::default();
        for integration in ["acme", "acme2"] {
            cache.integrations.insert(
                integration.into(),
                SyncedProfiles {
                    synced_at: Timestamp::UNIX_EPOCH,
                    revision: 0,
                    source: None,
                    config_file: None,
                    profiles: vec![aws(integration, "test", "AdministratorAccess")],
                },
            );
        }
        let ids = |q: &str| {
            cache
                .find(q)
                .iter()
                .map(|p| p.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("acme/test"), ["acme/test/AdministratorAccess"]);
        assert_eq!(ids("acme2 admin"), ["acme2/test/AdministratorAccess"]);
        assert_eq!(ids("test admin").len(), 2);
        assert_eq!(ids("cm").len(), 2);
    }

    #[test]
    fn accounts_named_alike_take_their_ids_and_others_stay() {
        let sub = |name: &str, id: &str| {
            Profile::new(
                "work",
                name,
                "user",
                Target::Azure {
                    subscription_id: id.into(),
                    subscription_name: name.into(),
                    tenant_id: "t".into(),
                },
            )
        };
        let token = Profile::new("work", "pay-as-you-go", "token", Target::Token {});
        let mut profiles = vec![
            sub("Pay-As-You-Go", "1111-AAAA"),
            sub("Pay As You Go", "2222"),
            sub("Prod", "3333"),
            token.clone(),
        ];
        disambiguate_accounts(&mut profiles, |target| match target {
            Target::Azure {
                subscription_id,
                subscription_name,
                ..
            } => Some((subscription_name, subscription_id)),
            _ => None,
        });
        let ids: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "work/pay-as-you-go-1111-aaaa/user",
                "work/pay-as-you-go-2222/user",
                "work/prod/user",
                "work/pay-as-you-go/token"
            ]
        );
        // One account under one name is left alone, however many profiles.
        let mut same = vec![sub("Prod", "3333"), sub("Prod", "3333")];
        disambiguate_accounts(&mut same, |t| match t {
            Target::Azure {
                subscription_id,
                subscription_name,
                ..
            } => Some((subscription_name, subscription_id)),
            _ => None,
        });
        assert_eq!(same[0].id, "work/prod/user");
        let error = check_unique_ids("work", &same).unwrap_err().to_string();
        assert!(error.contains("would both be work/prod/user"), "{error}");
        assert!(check_unique_ids("work", &profiles).is_ok());
    }
}
