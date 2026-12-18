//! The audit log of what was handed out.

use serde_json::Value;

#[cfg(unix)]
use crate::support::Fob;
use crate::support::{synced_portal, texts};

/// A handout's entry has the expiry of what was handed over: an EKS token
/// ends long before the session that signed it.
#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_has_the_expiry_of_what_was_handed_over() {
    let (fob, _server) = synced_portal("audit-eks").await;
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    fob.write_config(&format!("[audit]\nenabled = true\n\n{config}"));
    let args = [
        "creds",
        "acme/dev/Admin",
        "--format",
        "k8s-exec",
        "--cluster",
        "dev",
    ];
    let (stdout, _) = fob.ok(&args);
    let response: Value = serde_json::from_str(&stdout).unwrap();
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    let entry: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["event"], "handed", "{entry}");
    assert_eq!(entry["via"], "k8s-exec", "{entry}");
    let (logged, delivered) = (
        entry["expires_at"].as_str().unwrap(),
        response["status"]["expirationTimestamp"].as_str().unwrap(),
    );
    // kubectl's format has whole seconds.
    let apart =
        logged.parse::<jiff::Timestamp>().unwrap() - delivered.parse::<jiff::Timestamp>().unwrap();
    assert!(apart.as_secs().abs() < 1, "{logged} vs {delivered}");
}

/// Credentials that cannot be put in the format asked for are not handed
/// over, so nothing is recorded; a profile that can never be AWS is refused
/// before anything is fetched.
#[cfg(unix)]
#[test]
fn a_failed_conversion_records_no_handout() {
    let fob = Fob::new("audit-conversion");
    fob.write_config(
        r#"[audit]
enabled = true

[integrations.a]
type = "command"
command = ["printf", "%s", '{"env":{"A_SYNTHETIC":"dummy"}}']
"#,
    );
    let output = fob.run(&[
        "creds",
        "a/default/printf",
        "--format",
        "credential-process",
    ]);
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success() && stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("is not an AWS profile"), "{stderr}");
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl"));
    assert!(log.unwrap_or_default().is_empty());
}

/// The audit log records what was handed out, under an agent too, and
/// never a secret.
#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_records_handouts_without_secrets() {
    let (fob, _server) = synced_portal("audit").await;
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    std::fs::write(
        fob.config_file(),
        format!("[audit]\nenabled = true\n\n{config}"),
    )
    .unwrap();
    fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let output = fob.run_as_agent(&["exec", "acme/dev/Admin", "--", "fob-e2e-no-such-command"]);
    assert_eq!(output.status.code(), Some(127));
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    assert!(
        !log.contains("role-session") && !log.contains("ASIA"),
        "the audit log holds a credential"
    );
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{log}");
    assert_eq!(lines[0]["command"], "creds");
    assert_eq!(lines[0]["event"], "handed");
    assert_eq!(lines[0]["via"], "credential-process");
    assert_eq!(lines[0]["profile"], "acme/dev/Admin");
    assert!(lines[0].get("agent").is_none());
    // A command that did not start says so after its launch.
    assert_eq!(lines[1]["command"], "exec");
    assert_eq!(lines[1]["event"], "launch");
    assert_eq!(lines[1]["agent"], "CLAUDECODE");
    assert_eq!(lines[1]["expires_at"], "2100-01-01T00:00:00Z");
    assert_eq!(lines[2]["event"], "launch-failed");
    assert_eq!(lines[2]["via"], lines[1]["via"]);

    // A flag that does not fit the profile fails before anything is handed
    // out, and `--server` is one entry naming the endpoint alone.
    let output = fob.run(&["exec", "acme/dev/Admin", "--token-file", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    fob.ok(&["exec", "acme/dev/Admin", "--server", "--", "true"]);
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4, "{log}");
    assert_eq!(lines[3]["event"], "launch");
    assert_eq!(lines[3]["via"], "aws-container");

    // A file that may not be run fails to start the same way.
    #[cfg(unix)]
    {
        let script = fob.root.join("not-executable");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        let output = fob.run(&["exec", "acme/dev/Admin", "--", script.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(126));
        let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
        let events: Vec<String> = log
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["event"].to_string())
            .collect();
        assert_eq!(events[4..], ["\"launch\"", "\"launch-failed\""], "{log}");
        std::fs::remove_file(script).unwrap();
    }

    // A clipboard that refused handed nothing out.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = fob.root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for tool in ["pbcopy", "wl-copy", "xclip", "xsel"] {
            let path = bin.join(tool);
            std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = fob
            .command(&["console", "acme/dev/Admin", "--copy"])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_TTY")
            .env_remove("SSH_CLIENT")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 6, "{log}");
    }

    // A log that cannot be written is reported, and the command goes on.
    let log = fob.root.join("state/omnifob/audit.jsonl");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    let output = fob.run(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("could not write the audit log"), "{stderr}");
}
