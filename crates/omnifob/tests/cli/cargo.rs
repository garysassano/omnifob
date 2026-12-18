//! Cargo's credential provider and registry tokens.

#[cfg(unix)]
use std::path::Path;

use serde_json::{Value, json};

#[cfg(unix)]
use crate::support::newly_audited;
use crate::support::{Fob, texts};

/// A command integration's program that reads a line from stdin, as a
/// prompt would, and says in its token whether it got one.
#[cfg(unix)]
fn reading_helper(fob: &Fob) -> std::path::PathBuf {
    let (helper, runs) = (fob.root.join("helper"), fob.root.join("runs"));
    std::fs::write(
        &helper,
        format!(
            "echo run >> '{}'\nif read -r line; then got=swallowed; else got=clean; fi\necho \"{{\\\"env\\\":{{\\\"CARGO_REGISTRY_TOKEN\\\":\\\"$got\\\",\\\"CARGO_REGISTRIES_CORP_TOKEN\\\":\\\"$got\\\"}}}}\"\n",
            runs.display()
        ),
    )
    .unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\nname = \"h\"\ncommand = ['/bin/sh', '{}']\n",
        helper.display()
    ));
    fob.ok(&["sync"]);
    runs
}

/// Under the Cargo plugin, stdin carries Cargo's requests: a command
/// integration's program must not take the next one.
#[cfg(unix)]
#[test]
fn a_command_helper_cannot_take_cargos_next_request() {
    use std::io::Write;
    let fob = Fob::new("cargo-helper-stdin");
    let runs = reading_helper(&fob);
    let request = serde_json::to_string(&json!({
        "v": 1,
        "kind": "get",
        "operation": "read",
        "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
        "args": ["c/default/h"]
    }))
    .unwrap()
        + "\n";
    let mut child = fob
        .command(&["--cargo-plugin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(request.as_bytes()).unwrap();
    stdin.flush().unwrap();
    // The second request goes out once the program runs, as Cargo's would
    // after an answer, so a program reading the pipe would get it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !runs.exists() {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = stdin.write_all(request.as_bytes());
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    let answers: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(answers.len(), 3, "{stdout}");
    for answer in &answers[1..] {
        assert_eq!(answer["Ok"]["token"], "clean", "{stdout}");
    }
}

/// Input piped to `fob exec` is the command's, not the helper's.
#[cfg(unix)]
#[test]
fn piped_input_reaches_the_command_not_the_helper() {
    let fob = Fob::new("exec-helper-stdin");
    reading_helper(&fob);
    let out = fob.run_with_stdin(
        &[
            "exec",
            "c/default/h",
            "--",
            "/bin/sh",
            "-c",
            "cat; echo \"$CARGO_REGISTRY_TOKEN\"",
        ],
        "for the command\n",
    );
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(stdout, "for the command\nclean\n");
}

#[test]
fn cargo_credential_provider_serves_crates_io_and_custom_registries() {
    let fob = Fob::new("cargo-plugin");
    fob.write_config(
        "[audit]\nenabled = true\n\n\
         [integrations.crates-io]\ntype = \"token\"\npreset = \"crates-io\"\n\n\
         [integrations.corp-reg]\ntype = \"token\"\n\
         [integrations.corp-reg.secrets]\ntoken = [\"CARGO_REGISTRIES_CORP_TOKEN\"]\n",
    );
    let login = fob.run_with_stdin(&["login", "crates-io", "--token-stdin"], "cio_secret_1\n");
    assert!(login.status.success(), "{}", texts(&login).1);
    let login = fob.run_with_stdin(&["login", "corp-reg", "--token-stdin"], "corp_secret_2\n");
    assert!(login.status.success(), "{}", texts(&login).1);

    let req = |lines: &[Value]| -> Vec<Value> {
        let input = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let output = fob.run_with_stdin(&["--cargo-plugin"], &input);
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        stdout
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap_or_else(|e| panic!("{l}: {e}")))
            .collect()
    };

    // Hello + auto-routed crates.io + url-not-supported for another registry +
    // explicit profile for custom registry + operation-not-supported for login/logout.
    let responses = req(&[
        json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "get",
            "operation": "read",
            "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
            "args": ["corp-reg/default/token"]
        }),
        json!({
            "v": 1,
            "kind": "login",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "logout",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
    ]);
    assert_eq!(responses.len(), 6, "{responses:?}");
    assert_eq!(responses[0], json!({ "v": [1] }));
    assert_eq!(
        responses[1],
        json!({
            "Ok": {
                "kind": "get",
                "token": "cio_secret_1",
                "cache": "session",
                "operation_independent": true
            }
        })
    );
    assert_eq!(
        responses[2],
        json!({ "Err": { "kind": "url-not-supported" } })
    );
    assert_eq!(
        responses[3],
        json!({
            "Ok": {
                "kind": "get",
                "token": "corp_secret_2",
                "cache": "session",
                "operation_independent": true
            }
        })
    );
    assert_eq!(
        responses[4],
        json!({ "Err": { "kind": "operation-not-supported" } })
    );
    assert_eq!(
        responses[5],
        json!({ "Err": { "kind": "operation-not-supported" } })
    );

    // Audit log records cargo-credential deliveries.
    let audit = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"command\":\"cargo-credential\"")
            && audit.contains("\"via\":\"cargo-credential\"")
            && audit.contains("\"profile\":\"crates-io/default/crates-io\""),
        "{audit}"
    );

    // Under a restricted agent, disallowed profiles are refused cleanly.
    fob.write_config(
        "[agent]\nprofiles = [\"corp-reg/*/*\"]\n\n\
         [integrations.crates-io]\ntype = \"token\"\npreset = \"crates-io\"\n",
    );
    let output = fob
        .command(&["--cargo-plugin"])
        .env("CLAUDECODE", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut child = output;
        let payload = serde_json::to_string(&json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }))
        .unwrap()
            + "\n";
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{stderr}");
        let lines: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0], json!({ "v": [1] }));
        assert_eq!(lines[1]["Err"]["kind"], "other");
        assert!(
            lines[1]["Err"]["message"]
                .as_str()
                .unwrap()
                .contains("is not open to agents"),
            "{lines:?}"
        );
    }

    // Multiple crates.io integrations without an explicit profile refuse clearly.
    fob.write_config(
        "[integrations.crates-a]\ntype = \"token\"\npreset = \"crates-io\"\n\n\
         [integrations.crates-b]\ntype = \"token\"\npreset = \"crates-io\"\n",
    );
    let responses = req(&[json!({
        "v": 1,
        "kind": "get",
        "operation": "publish",
        "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
        "args": []
    })]);
    assert_eq!(responses[1]["Err"]["kind"], "other");
    assert!(
        responses[1]["Err"]["message"]
            .as_str()
            .unwrap()
            .contains("several crates.io profiles"),
        "{responses:?}"
    );
}

/// A registry gets the token exported for it or none, through Cargo's own
/// protocol. Where the config already says that there is none, neither the
/// keychain nor a helper is asked.
#[cfg(unix)]
#[test]
fn a_registry_gets_its_own_token_or_none() {
    use std::os::unix::fs::PermissionsExt;

    let fob = Fob::new("cargo-registries");
    let helper = fob.root.join("helper");
    std::fs::write(
        &helper,
        "#!/bin/sh\necho '{\"env\":{\"CARGO_REGISTRIES_CORP_TOKEN\":\"corp-1\"},\"expires_at\":\"2100-01-01T00:00:00Z\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ended = fob.root.join("ended");
    std::fs::write(
        &ended,
        "#!/bin/sh\necho '{\"env\":{\"CARGO_REGISTRIES_CORP_TOKEN\":\"ended-1\"},\"expires_at\":\"2020-01-01T00:00:00Z\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&ended, std::fs::Permissions::from_mode(0o755)).unwrap();
    let token = |name: &str, var: &str| {
        format!(
            "[integrations.{name}]\ntype = \"token\"\n[integrations.{name}.secrets]\ntoken = [\"{var}\"]\n\n"
        )
    };
    let command = |name: &str, program: &Path| {
        format!(
            "[integrations.{name}]\ntype = \"command\"\ncommand = ['{}']\n\n",
            program.display()
        )
    };
    let config = format!(
        "[audit]\nenabled = true\n\n{}{}{}{}{}",
        token("crates-a", "CARGO_REGISTRY_TOKEN"),
        token("crates-b", "CARGO_REGISTRY_TOKEN"),
        token("npm", "NPM_TOKEN"),
        command("corp", &helper),
        command("ended", &ended),
    );
    fob.write_config(&config);
    for name in ["crates-a", "crates-b"] {
        let login = fob.run_with_stdin(&["login", name, "--token-stdin"], &format!("{name}-1\n"));
        assert!(login.status.success(), "{}", texts(&login).1);
    }
    // Another config, for `--config`, with one crates.io integration.
    let other = fob.root.join("other.toml");
    std::fs::write(&other, token("crates-b", "CARGO_REGISTRY_TOKEN")).unwrap();
    let other = other.to_str().unwrap().to_string();
    let (profiles, _) = fob.ok(&["list", "--json"]);
    let profiles: Value = serde_json::from_str(&profiles).unwrap();
    let id = |name: &str| {
        let all = profiles["profiles"].as_array().unwrap();
        let found = all.iter().filter_map(|p| p["id"].as_str());
        let mut found = found.filter(|id| id.starts_with(&format!("{name}/")));
        found
            .next()
            .unwrap_or_else(|| panic!("no {name}: {profiles}"))
            .to_string()
    };

    let mut seen = 0;
    newly_audited(&fob, &mut seen);
    let mut ask = |active: Option<&str>, registry: &str, args: &[&str]| {
        let (index, name) = match registry {
            "crates.io" => ("sparse+https://index.crates.io/", None),
            name => ("sparse+https://registry.example.com/index/", Some(name)),
        };
        let request = json!({
            "v": 1, "kind": "get", "operation": "read", "args": args,
            "registry": { "index-url": index, "name": name },
        });
        let file = fob.root.join("request");
        std::fs::write(&file, format!("{request}\n")).unwrap();
        let mut command = fob.command(&["--cargo-plugin"]);
        if let Some(active) = active {
            command.env("OMNIFOB_PROFILE", active);
        }
        let output = command
            .stdin(std::fs::File::open(&file).unwrap())
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert_eq!(lines[0], json!({ "v": [1] }));
        (
            lines[1].clone(),
            stderr.to_string(),
            newly_audited(&fob, &mut seen),
        )
    };
    let not_this = json!({ "Err": { "kind": "url-not-supported" } });

    // A provider in `global-credential-providers` is asked for every
    // registry: crates.io's token is for crates.io alone.
    let crates_a = id("crates-a");
    let (answer, _, audited) = ask(None, "crates.io", &[&crates_a]);
    assert_eq!(answer["Ok"]["token"], "crates-a-1", "{answer}");
    assert_eq!(audited, [format!("handed cargo-credential {crates_a}")]);
    let (answer, stderr, audited) = ask(None, "corp", &[&crates_a]);
    assert_eq!(answer, not_this);
    assert!(stderr.contains("CARGO_REGISTRIES_CORP_TOKEN"), "{stderr}");
    assert!(audited.is_empty(), "{audited:?}");
    // A profile's only value is not taken for the registry's. Nobody signed
    // in to this one, so asking for its secret would have said so instead.
    let (answer, _, audited) = ask(None, "corp", &[&id("npm")]);
    let message = answer["Err"]["message"].as_str().unwrap();
    assert!(
        message.contains("does not export CARGO_REGISTRIES_CORP_TOKEN"),
        "{answer}"
    );
    assert!(audited.is_empty(), "{audited:?}");
    // A helper's answer carries its expiry; one that has ended is refused.
    let corp = id("corp");
    let (answer, _, audited) = ask(None, "corp", &[&corp]);
    assert_eq!(answer["Ok"]["token"], "corp-1", "{answer}");
    assert_eq!(answer["Ok"]["cache"], "expires", "{answer}");
    assert_eq!(answer["Ok"]["expiration"], 4_102_444_800_i64, "{answer}");
    assert_eq!(audited, [format!("handed cargo-credential {corp}")]);
    let (answer, _, audited) = ask(None, "other", &[&corp]);
    assert_eq!(answer, not_this);
    assert!(audited.is_empty(), "{audited:?}");
    let (answer, _, audited) = ask(None, "corp", &[&id("ended")]);
    assert_eq!(answer["Err"]["kind"], "other", "{answer}");
    assert!(
        !answer.to_string().contains("ended-1"),
        "the ended token is in the answer"
    );
    assert!(audited.is_empty(), "{audited:?}");

    // Two crates.io profiles: the one `fob exec` named, or neither.
    let (answer, _, audited) = ask(None, "crates.io", &[]);
    let message = answer["Err"]["message"].as_str().unwrap();
    assert!(message.contains("several crates.io profiles"), "{answer}");
    assert!(audited.is_empty(), "{audited:?}");
    let crates_b = id("crates-b");
    let (answer, _, _) = ask(Some(&crates_b), "crates.io", &[]);
    assert_eq!(answer["Ok"]["token"], "crates-b-1", "{answer}");
    let (answer, _, _) = ask(Some(&corp), "crates.io", &[]);
    assert_eq!(answer["Err"]["kind"], "other", "{answer}");
    // The config named in the arguments decides what there is.
    let (answer, _, _) = ask(None, "crates.io", &["--config", &other]);
    assert_eq!(answer["Ok"]["token"], "crates-b-1", "{answer}");
    let (answer, _, _) = ask(None, "crates.io", &["--config", &other, &crates_a]);
    assert!(
        answer["Err"]["message"]
            .as_str()
            .unwrap()
            .contains(&crates_a),
        "{answer}"
    );
    // A refusal answers its own request only: the next one in the same
    // session is served as sent.
    let refused = json!({
        "v": 1, "kind": "get", "operation": "read", "args": [&crates_a],
        "registry": { "index-url": "sparse+https://registry.example.com/index/", "name": "corp" },
    });
    let served = json!({
        "v": 1, "kind": "get", "operation": "read", "args": [&crates_a],
        "registry": { "index-url": "sparse+https://index.crates.io/" },
    });
    let output = fob.run_with_stdin(&["--cargo-plugin"], &format!("{refused}\n{served}\n"));
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[1], not_this);
    assert_eq!(lines[2]["Ok"]["token"], "crates-a-1", "{stdout}");
    assert_eq!(
        newly_audited(&fob, &mut seen),
        [format!("handed cargo-credential {crates_a}")]
    );
}
