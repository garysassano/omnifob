//! Bad input and unreadable data never reach output, logs or state.

use serde_json::json;

use crate::support::{Fob, texts};

/// Bad helper output and undecodable stored data never reach what fob
/// prints, logs at the most verbose level, audits or keeps in its state
/// directory. The assertions only say whether the sentinel is there, so a
/// failure does not print it.
#[cfg(unix)]
#[test]
fn bad_input_leaves_no_sentinel_anywhere() {
    use std::os::unix::fs::PermissionsExt;

    const SENTINEL: &str = "sentinel-7f3a";
    let fob = Fob::new("sentinel-sweep").with_var("OMNIFOB_LOG", "trace");
    // Each helper answers badly in its own way, with the sentinel where a
    // secret would be.
    let helpers = [
        ("text", format!("echo 'not json {SENTINEL}'")),
        ("shape", format!("echo '{{\"env\":\"{SENTINEL}\"}}'")),
        (
            "expiry",
            format!("echo '{{\"env\":{{\"A\":\"{SENTINEL}\"}},\"expires_at\":\"{SENTINEL}\"}}'"),
        ),
        (
            "ended",
            format!(
                "echo '{{\"env\":{{\"A\":\"{SENTINEL}\"}},\"expires_at\":\"2020-01-01T00:00:00Z\"}}'"
            ),
        ),
        (
            "aws",
            format!(
                "echo '{{\"Version\":1,\"AccessKeyId\":\"\",\"SecretAccessKey\":\"{SENTINEL}\"}}'"
            ),
        ),
        ("failing", format!("echo '{SENTINEL}'; exit 3")),
    ];
    let mut config = String::from("[audit]\nenabled = true\n\n");
    let dir = fob.root.join("helpers");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, body) in &helpers {
        let helper = dir.join(name);
        std::fs::write(&helper, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let format = if *name == "aws" {
            "format = \"credential-process\"\n"
        } else {
            ""
        };
        config.push_str(&format!(
            "[integrations.{name}]\ntype = \"command\"\ncommand = ['{}']\n{format}\n",
            helper.display()
        ));
    }
    // A stored sign-in that does not decode as one.
    config.push_str("[integrations.stored]\ntype = \"token\"\n[integrations.stored.secrets]\ntoken = [\"TOKEN\"]\n");
    fob.write_config(&config);
    fob.put_secret(
        "token/stored/secrets",
        &json!({ "unexpected": SENTINEL, "token": [SENTINEL] }),
    );

    let mut runs = vec![
        vec!["sync".to_string()],
        vec!["status".into()],
        vec!["status".into(), "--json".into()],
        vec!["check".into(), "--json".into()],
        vec!["list".into(), "--json".into()],
    ];
    for name in helpers.iter().map(|(name, _)| *name).chain(["stored"]) {
        for args in [
            vec![
                "exec".to_string(),
                name.to_string(),
                "--".into(),
                "/bin/sh".into(),
                "-c".into(),
                "true".into(),
            ],
            vec!["creds".into(), name.into()],
            vec![
                "creds".into(),
                name.into(),
                "--format".into(),
                "credential-process".into(),
            ],
            vec!["env".into(), name.into()],
            vec!["check".into(), name.into(), "--json".into()],
        ] {
            runs.push(args);
        }
    }
    let mut leaks = Vec::new();
    for args in &runs {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = fob.run(&args);
        let (stdout, stderr) = texts(&output);
        if stderr.contains(SENTINEL) {
            leaks.push(format!("stderr of fob {}", args.join(" ")));
        }
        if stdout.contains(SENTINEL) {
            leaks.push(format!("stdout of fob {}", args.join(" ")));
        }
    }
    let state = fob.root.join("state");
    let mut dirs = vec![state];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if std::fs::read(&path)
                .unwrap()
                .windows(SENTINEL.len())
                .any(|w| w == SENTINEL.as_bytes())
            {
                leaks.push(format!("{}", path.display()));
            }
        }
    }
    assert!(leaks.is_empty(), "the sentinel is in: {leaks:#?}");
}

/// A config that does not load is reported by place and key, never by
/// quoting the line, whatever the output: it may hold a client secret.
#[test]
fn a_broken_config_is_reported_without_its_values() {
    let fob = Fob::new("config-redacted");
    let gcp = |secret: &str| {
        format!("[integrations.g]\ntype = \"gcp\"\nclient_id = \"id\"\nclient_secret = {secret}\n")
    };
    for (config, says) in [
        // Broken syntax, a value of the wrong type, and one that is refused.
        (gcp("sentinel-7f3a"), "line 4, column 17, `client_secret`: "),
        (
            gcp("\"sentinel-7f3a"),
            "line 4, column ",
        ),
        (
            gcp("[\"sentinel-7f3a\"]"),
            "`client_secret` in [integrations.g]: invalid type, expected a string",
        ),
        (
            "[integrations.t]\ntype = \"token\"\nsecrets = { key = \"sentinel-7f3a\" }\n".to_string(),
            "`secrets.key` in [integrations.t]: invalid type, expected a sequence",
        ),
        (
            "[integrations.t]\ntype = \"token\"\nsecrets = { key = [\"sentinel-7f3a\"] }\n".to_string(),
            "secrets.key[0] is not an environment variable name",
        ),
        (
            "[integrations.t]\ntype = \"token\"\npreset = \"hetzner\"\nverify_url = \"http://u:sentinel-7f3a@x.test/me?k=sentinel-7f3a\"\n".to_string(),
            "verify_url 'http://x.test/me' must be an https:// URL",
        ),
    ] {
        fob.write_config(&config);
        let outputs = [
            fob.run(&["config", "check"]),
            fob.run(&["config", "check", "--json"]),
            fob.run_as_agent(&["config", "check"]),
            fob.run_as_agent(&["exec", "g/x/y", "--", "true"]),
            fob.run(&["rename", "g", "h"]),
            fob.command(&["status", "--json"])
                .env("OMNIFOB_LOG", "trace")
                .output()
                .unwrap(),
        ];
        for (i, output) in outputs.iter().enumerate() {
            let (stdout, stderr) = texts(output);
            let all = format!("{stdout}{stderr}");
            // Neither assertion prints the output, which may hold the value.
            assert!(!all.contains("sentinel"), "output {i} for {says}");
            if i < 3 {
                assert!(!output.status.success(), "output {i} for {says}");
                assert!(all.contains(says), "output {i} lacks {says}");
            }
        }
    }
}

/// A stored sign-in that cannot be read is warned about without its value.
#[test]
fn an_unreadable_sign_in_is_reported_without_its_values() {
    let fob = Fob::new("stored-redacted");
    fob.write_config("[integrations.t]\ntype = \"token\"\npreset = \"hetzner\"\n");
    for stored in [
        json!("sentinel-7f3a"),
        json!({ "token": ["sentinel-7f3a"] }),
    ] {
        fob.put_secret("token/t/secrets", &stored);
        for args in [
            &["status", "--json"][..],
            &["creds", "t/default/hetzner"],
            &["check", "--json"],
        ] {
            let output = fob
                .command(args)
                .env("OMNIFOB_ERROR_FORMAT", "json")
                .output()
                .unwrap();
            let (stdout, stderr) = texts(&output);
            assert!(
                !format!("{stdout}{stderr}").contains("sentinel"),
                "fob {args:?}"
            );
            if args[0] == "creds" {
                assert!(stderr.contains("ignoring keychain entry 'token/t/secrets'"));
                assert!(stderr.contains("invalid type, expected a "));
            }
        }
    }
}
