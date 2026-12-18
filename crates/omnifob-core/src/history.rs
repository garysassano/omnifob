//! When each profile was last used, so pickers can list recent ones first.
//! Kept in the state directory; it holds profile ids and times only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Older entries are dropped beyond this many profiles.
const LIMIT: usize = 100;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct History {
    #[serde(default)]
    pub used: BTreeMap<String, Timestamp>,
}

pub fn file() -> anyhow::Result<PathBuf> {
    Ok(crate::paths::state_dir()?.join("history.json"))
}

/// How long to wait for another command to note a use. Short, as a command
/// about to run should not wait for this.
const UPDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

impl History {
    /// Loads the history; a missing or unreadable file is an empty history.
    pub fn load(path: &Path) -> Self {
        Self::read(path).unwrap_or_default()
    }

    /// The history, empty when there is no file or it makes no sense.
    fn read(path: &Path) -> std::io::Result<Self> {
        // Through `retry_busy`: on Windows, a read refused while another
        // process replaces the file would otherwise start the history over.
        match crate::files::retry_busy(|| std::fs::read_to_string(path)) {
            Ok(text) => Ok(serde_json::from_str(&text).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Notes a use in the file at `path`, keeping those that other commands
    /// note at the same time.
    pub fn record(path: &Path, profile_id: &str, now: Timestamp) -> anyhow::Result<()> {
        Self::update(path, UPDATE_TIMEOUT, |history| {
            history.note(profile_id, now)
        })
    }

    /// Files the uses of an integration's profiles under its new name.
    pub fn rename(path: &Path, old: &str, new: &str) -> anyhow::Result<()> {
        let prefix = format!("{old}/");
        Self::update(path, UPDATE_TIMEOUT, |history| {
            for (id, at) in std::mem::take(&mut history.used) {
                let id = match id.strip_prefix(&prefix) {
                    Some(rest) => format!("{new}/{rest}"),
                    None => id,
                };
                history.note(&id, at);
            }
        })
    }

    fn update(
        path: &Path,
        wait: std::time::Duration,
        change: impl FnOnce(&mut Self),
    ) -> anyhow::Result<()> {
        let Some(_lock) = crate::store::try_lock_blocking("history", wait)? else {
            anyhow::bail!("another command is writing it");
        };
        let mut history = Self::read(path)?;
        change(&mut history);
        crate::files::write_private(path, serde_json::to_string(&history)?)
    }

    fn note(&mut self, profile_id: &str, now: Timestamp) {
        let last = self.used.entry(profile_id.to_string()).or_insert(now);
        *last = now.max(*last);
        if self.used.len() > LIMIT {
            let mut by_age: Vec<(Timestamp, String)> =
                self.used.iter().map(|(id, at)| (*at, id.clone())).collect();
            by_age.sort();
            for (_, id) in by_age.into_iter().take(self.used.len() - LIMIT) {
                self.used.remove(&id);
            }
        }
    }

    /// Sorts ids so the most recently used come first; the others keep their
    /// order after them.
    pub fn sort_recent_first<T>(&self, items: &mut [T], id: impl Fn(&T) -> &str) {
        items.sort_by(|a, b| {
            let (a, b) = (self.used.get(id(a)), self.used.get(id(b)));
            b.cmp(&a)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;

    #[test]
    fn recent_first_then_original_order() {
        let t0: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let mut h = History::default();
        h.note("b", t0);
        h.note("d", t0 + SignedDuration::from_mins(5));
        let mut ids = vec!["a", "b", "c", "d"];
        h.sort_recent_first(&mut ids, |s| s);
        assert_eq!(ids, ["d", "b", "a", "c"]);
    }

    #[test]
    fn uses_noted_at_the_same_time_are_all_kept() {
        let dir = std::env::temp_dir().join(format!("omnifob-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("history.json");
        let context = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build();
        let t0: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        // Exercise the merge independently of the short deadline on
        // interactive commands. Each write includes a filesystem sync.
        let record = |id: &str, at: Timestamp| {
            History::update(&file, std::time::Duration::from_secs(30), |h| {
                h.note(id, at)
            })
            .unwrap();
        };
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let (start, context) = (&start, context.clone());
                scope.spawn(move || {
                    let _cx = context.enter();
                    start.wait();
                    for i in 0..5 {
                        record(&format!("p{thread}-{i}"), t0);
                        let at = t0 + SignedDuration::from_secs(thread);
                        record("shared", at);
                    }
                });
            }
        });
        let history = History::load(&file);
        assert_eq!(history.used.len(), 21);
        assert_eq!(history.used["shared"], t0 + SignedDuration::from_secs(3));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_busy_history_is_left_alone() {
        let _cx = crate::Context::builder()
            .keychain(crate::store::Keychain::Memory)
            .build()
            .enter();
        let file = std::env::temp_dir().join(format!(
            "omnifob-busy-history-{}/history.json",
            std::process::id()
        ));
        History::record(&file, "first", Timestamp::now()).unwrap();
        let before = std::fs::read(&file).unwrap();
        let _lock = crate::store::try_lock_blocking("history", std::time::Duration::ZERO)
            .unwrap()
            .unwrap();
        let result = History::update(&file, std::time::Duration::ZERO, |_| {
            panic!("lock was bypassed")
        });
        assert!(result.unwrap_err().to_string().contains("another command"));
        assert_eq!(std::fs::read(&file).unwrap(), before);
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[test]
    fn keeps_the_most_recent_entries() {
        let t0: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let mut h = History::default();
        for i in 0..(LIMIT as i64 + 5) {
            h.note(&format!("p{i}"), t0 + SignedDuration::from_secs(i));
        }
        assert_eq!(h.used.len(), LIMIT);
        assert!(!h.used.contains_key("p0"));
        assert!(h.used.contains_key(&format!("p{}", LIMIT + 4)));
    }
}
