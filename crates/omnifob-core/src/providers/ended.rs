//! Why fob dropped a session the provider would no longer renew, so every
//! later call says so and not only the one that found out: without it, the
//! next call finds nothing stored and says "not signed in", which reads as
//! if the user had never signed in.
//!
//! One small file per integration in the state directory, so parallel
//! commands never rewrite each other's entries. It holds the reason and a
//! time, no secret. Without a state directory (a library context that set
//! none) nothing is recorded, and the plain "not signed in" stays.

use std::path::PathBuf;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::Error;

/// A session the provider ended, as fob found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// When fob found the session ended, which may be long after it did.
    pub detected_at: Timestamp,
    /// The message the call that found it gave, repeated as it was.
    pub reason: String,
}

fn file(integration: &str) -> anyhow::Result<PathBuf> {
    let dir = crate::paths::state_dir()?.join("ended");
    Ok(crate::files::key_file(&dir, integration, ".json"))
}

/// Notes that the session of `integration` ended, with the message that said
/// why. Best effort: a session that cannot be noted still ends.
pub(crate) fn record(integration: &str, reason: &str) {
    let Ok(path) = file(integration) else {
        return;
    };
    let ended = Ended {
        detected_at: Timestamp::now(),
        reason: reason.to_string(),
    };
    let written = serde_json::to_string(&ended)
        .map_err(anyhow::Error::from)
        .and_then(|text| crate::files::write_private(&path, text));
    if let Err(e) = written {
        tracing::debug!("could not note that '{integration}' ended: {e:#}");
    }
}

/// The ended session of `integration`, if fob dropped one and nothing has
/// been stored since.
pub fn get(integration: &str) -> Option<Ended> {
    let text = std::fs::read_to_string(file(integration).ok()?).ok()?;
    serde_json::from_str(&text).ok()
}

/// Forgets the note, once the integration signs in again or signs out.
pub(crate) fn clear(integration: &str) {
    if let Ok(path) = file(integration)
        && let Err(e) = std::fs::remove_file(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::debug!("could not remove {}: {e}", path.display());
    }
}

/// Moves the note with an integration that is renamed.
pub(crate) fn rename(old: &str, new: &str) {
    if let (Ok(from), Ok(to)) = (file(old), file(new))
        && from.exists()
        && let Err(e) = std::fs::rename(&from, &to)
    {
        tracing::debug!("could not move {}: {e}", from.display());
    }
}

/// The error for an integration with nothing stored: why its session ended
/// when fob dropped it, else "not signed in".
pub(crate) fn not_signed_in(integration: &str) -> Error {
    match get(integration) {
        Some(ended) => Error::needs_login(integration, ended.reason),
        None => Error::not_signed_in(integration),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Context;

    #[tokio::test]
    async fn the_reason_outlives_the_call_that_found_it() {
        let dir = std::env::temp_dir().join(format!("omnifob-ended-{}", std::process::id()));
        let cx = Context::builder().state_dir(&dir).build();
        cx.scope(async {
            let message = |e: Error| e.to_string();
            assert_eq!(
                message(not_signed_in("acme")),
                "not signed in to 'acme'; run `fob login acme`"
            );
            record("acme", "the session for 'acme' has ended");
            assert_eq!(
                message(not_signed_in("acme")),
                "the session for 'acme' has ended; run `fob login acme`"
            );
            assert!(matches!(
                not_signed_in("acme"),
                Error::NeedsLogin { integration, .. } if integration == "acme"
            ));

            rename("acme", "corp");
            assert!(get("acme").is_none());
            assert_eq!(
                get("corp").unwrap().reason,
                "the session for 'acme' has ended"
            );
            clear("corp");
            assert!(get("corp").is_none());
            clear("corp"); // nothing to clear is fine
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn without_a_state_directory_nothing_is_noted() {
        let cx = Context::builder().build();
        cx.scope(async {
            record("acme", "ended");
            assert!(get("acme").is_none());
            assert!(matches!(
                not_signed_in("acme"),
                Error::NeedsLogin { reason, .. } if reason == "not signed in to 'acme'"
            ));
        })
        .await;
    }
}
