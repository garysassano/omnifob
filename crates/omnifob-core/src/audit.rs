//! The local audit log: one JSON line per credential handed out, appended
//! to `audit.jsonl` in the state directory when `[audit] enabled = true`.
//! It records what was handed to whom and until when, never a secret.

use std::io::Write;

use jiff::Timestamp;
use serde::Serialize;

/// One handout.
#[derive(Debug, Clone, Serialize)]
pub struct Entry<'a> {
    pub timestamp: Timestamp,
    /// The fob command (`exec`, `creds`, `env`, `console`).
    pub command: &'a str,
    pub profile: &'a str,
    pub integration: &'a str,
    /// The coding agent's marker variable, when an agent ran the command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<&'a str>,
    /// How the credentials were handed over (`env`, `aws-container`,
    /// `azure-identity`, `gcp-adc`, `credential-process`, ...).
    pub via: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The provider's ID of a token that can be revoked (a minted
    /// Cloudflare token), which is not a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<&'a str>,
}

/// The log's path: `<state>/audit.jsonl`.
pub fn file() -> anyhow::Result<std::path::PathBuf> {
    Ok(crate::paths::state_dir()?.join("audit.jsonl"))
}

/// Appends `entry` as one line. The file is created private, and each line
/// is written in one call to a file opened for appending, so lines from
/// parallel commands do not interleave.
pub fn record(entry: &Entry<'_>) -> anyhow::Result<()> {
    let path = file()?;
    if let Some(dir) = path.parent() {
        crate::files::create_private_dir(dir)?;
    }
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    // Appended to in place, so a link at its path would send every line
    // elsewhere; `open_private` refuses one, and narrows a log created
    // before, or by hand, that others can read.
    let mut file = crate::files::open_private(&path, crate::files::Open::Append)?;
    // One write per line: with `O_APPEND`, lines from processes recording
    // at once are never interleaved.
    file.write_all(&line)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_append_and_leave_out_what_is_unknown() {
        let dir = std::env::temp_dir().join(format!("omnifob-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let context = crate::Context::builder().state_dir(&dir).build();
        let _entered = context.enter();
        let entry = Entry {
            timestamp: Timestamp::from_second(0).unwrap(),
            command: "exec",
            profile: "a/b/c",
            integration: "a",
            agent: Some("CLAUDECODE"),
            via: "env",
            expires_at: None,
            token_id: None,
        };
        record(&entry).unwrap();
        record(&Entry {
            agent: None,
            token_id: Some("t1"),
            ..entry
        })
        .unwrap();
        let text = std::fs::read_to_string(file().unwrap()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["agent"], "CLAUDECODE");
        assert!(lines[0].get("token_id").is_none());
        assert!(lines[1].get("agent").is_none());
        assert_eq!(lines[1]["token_id"], "t1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(file().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Many commands recording at once leave one whole line each.
    #[test]
    fn concurrent_lines_stay_whole() {
        let dir = std::env::temp_dir().join(format!("omnifob-audit-many-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let context = crate::Context::builder().state_dir(&dir).build();
        let profile = "p".repeat(3000);
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let (context, profile) = (context.clone(), &profile);
                scope.spawn(move || {
                    let _entered = context.enter();
                    for _ in 0..50 {
                        record(&Entry {
                            timestamp: Timestamp::from_second(thread).unwrap(),
                            command: "exec",
                            profile,
                            integration: "a",
                            agent: None,
                            via: "env",
                            expires_at: None,
                            token_id: None,
                        })
                        .unwrap();
                    }
                });
            }
        });
        let _entered = context.enter();
        let text = std::fs::read_to_string(file().unwrap()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 400);
        assert!(lines.iter().all(|l| l["profile"] == profile.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_log_is_refused_and_left_alone() {
        let dir = std::env::temp_dir().join(format!("omnifob-audit-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let context = crate::Context::builder().state_dir(&dir).build();
        let _entered = context.enter();
        let path = file().unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let entry = Entry {
            timestamp: Timestamp::from_second(0).unwrap(),
            command: "exec",
            profile: "a/b/c",
            integration: "a",
            agent: None,
            via: "env",
            expires_at: None,
            token_id: None,
        };
        assert!(record(&entry).is_err());
        assert!(!elsewhere.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
