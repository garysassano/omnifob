//! Help, version, status and warnings, for people and as JSON.

use std::path::Path;

use serde_json::{Value, json};
use wiremock::MockServer;

use crate::support::{Fob, error_line, lines, mount_portal, portal_config, synced_portal, texts};

/// The crates ship their own copy of the licence, since a symbolic link
/// checks out on Windows as a file holding the link's target.
#[test]
fn each_crate_ships_the_licence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let licence = std::fs::read_to_string(root.join("LICENSE")).unwrap();
    for krate in ["omnifob", "omnifob-core"] {
        let copy =
            std::fs::read_to_string(root.join("crates").join(krate).join("LICENSE")).unwrap();
        assert_eq!(copy, licence, "copy LICENSE to crates/{krate}/LICENSE");
    }
}

#[test]
fn help_and_version() {
    let fob = Fob::new("help");
    let (stdout, _) = fob.ok(&["--help"]);
    assert!(stdout.contains("One sign-in for every cloud"), "{stdout}");
    assert!(stdout.contains("Usage: fob"), "{stdout}");
    let (stdout, _) = fob.ok(&["--version"]);
    assert_eq!(stdout, format!("fob {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn status_selects_one_integration_before_reading_secrets() {
    let fob = Fob::new("status-one");
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);
    // Reading the unrelated sign-in would fail.
    std::fs::create_dir_all(fob.secret("aws-sso/acme/token")).unwrap();
    let (stdout, _) = fob.ok(&["status", "other"]);
    assert!(stdout.contains("other  aws-sso  signed out"), "{stdout}");
    assert!(!stdout.contains("fob login acme"), "{stdout}");

    let (stdout, _) = fob.ok(&["status", "other", "--json"]);
    let status: Value = serde_json::from_str(&stdout).unwrap();
    let rows = status["integrations"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "other");
    assert_eq!(rows[0]["run"], "fob login other");

    let error = error_line(&fob.run_as_agent(&["status", "nope"]));
    assert_eq!(error["code"], "integration_not_found", "{error}");
    assert_eq!(error["configured"], json!(["acme", "other"]), "{error}");
}

/// `fob status` says when the token of a sign-in that renews has expired,
/// rather than "signed in", and points to `fob check`, without asking the
/// provider; `fob list` agrees.
#[tokio::test(flavor = "multi_thread")]
async fn status_does_not_call_a_lapsed_portal_session_signed_in() {
    let (fob, server) = synced_portal("status-lapsed").await;
    let token = fob.secret("aws-sso/acme/token");
    let mut stored: Value =
        serde_json::from_str(&std::fs::read_to_string(&token).unwrap()).unwrap();
    stored["expires_at"] = json!("2020-01-01T00:00:00Z");
    stored["refresh_token"] = json!("refresh-1");
    std::fs::write(&token, stored.to_string()).unwrap();
    let asked = server.received_requests().await.unwrap().len();
    let (stdout, _) = fob.ok(&["status"]);
    assert!(stdout.contains("acme  aws-sso  token expired"), "{stdout}");
    assert!(
        stdout.contains("if the portal session is still open"),
        "{stdout}"
    );
    assert!(
        stdout.contains("`fob check` asks the providers"),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    let acme = &value["integrations"][0];
    assert_eq!(acme["needs_check"], json!(true), "{acme}");
    assert_eq!(acme["signed_in"], json!(true), "{acme}");
    assert_eq!(acme["renews"], json!(true), "{acme}");
    assert_eq!(server.received_requests().await.unwrap().len(), asked);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let list: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(list["profiles"][0]["sign_in"], "needs_check", "{list}");
}

/// `fob status --json` and `fob check --json` for scripts and status bars,
/// and `fob check --integration` for one sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn status_and_check_print_json() {
    let (fob, _server) = synced_portal("json").await;
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);

    let output = fob
        .command(&["status", "--json"])
        .env("OMNIFOB_PROFILE", "acme/prod/Admin")
        .env("OMNIFOB_EXPIRES_AT", "2100-01-01T00:00:00Z")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["active_profile"], "acme/prod/Admin");
    assert_eq!(status["active_expires_at"], "2100-01-01T00:00:00Z");
    let integrations = status["integrations"].as_array().unwrap();
    assert_eq!(integrations[0]["name"], "acme");
    assert_eq!(integrations[0]["type"], "aws-sso");
    assert_eq!(integrations[0]["signed_in"], true);
    assert_eq!(integrations[0]["profiles"], 2);
    assert!(integrations[0]["synced_at"].is_string());
    assert_eq!(integrations[1]["name"], "other");
    assert_eq!(integrations[1]["signed_in"], false);
    assert!(integrations[1]["synced_at"].is_null());

    // The text form: aligned columns, the active profile and sync age.
    let output = fob
        .command(&["status"])
        .env("OMNIFOB_PROFILE", "acme/prod/Admin")
        .output()
        .unwrap();
    let (stdout, _) = texts(&output);
    assert!(
        stdout.contains("Active in this shell: acme/prod/Admin\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("acme   aws-sso  signed in until"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "other  aws-sso  signed out (never signed in; run `fob login other`), 0 profiles, not synced"
        ),
        "{stdout}"
    );

    let output = fob.run(&["check", "--json"]);
    assert!(!output.status.success());
    let checked: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(checked["results"][0]["integration"], "acme");
    assert_eq!(checked["results"][0]["ok"], true);
    assert_eq!(checked["results"][1]["integration"], "other");
    assert_eq!(checked["results"][1]["ok"], false);
    assert!(
        checked["results"][1]["detail"]
            .as_str()
            .unwrap()
            .contains("fob login other")
    );
    assert!(checked["warnings"].is_array(), "{checked}");

    let (stdout, _) = fob.ok(&["check", "--integration", "acme"]);
    assert_eq!(lines(&stdout).len(), 1, "{stdout}");
    assert!(stdout.starts_with("ok   acme: "), "{stdout}");
    let stderr = fob.fails(&["check", "--integration", "nope"]);
    assert!(stderr.contains("nope"), "{stderr}");

    // The mock has no STS, so the profile's check fails, in JSON too.
    let output = fob.run(&["check", "acme/prod/Admin", "--json"]);
    assert!(!output.status.success());
    let checked: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(checked["results"][0]["profile"], "acme/prod/Admin");
    assert_eq!(checked["results"][0]["ok"], false);

    // Several full ids check each profile, in the order given, for an
    // agent too; words that are not all full ids still search for one.
    for run in [Fob::run, Fob::run_as_agent] {
        let output = run(
            &fob,
            &["check", "acme/prod/Admin", "acme/dev/Admin", "--json"],
        );
        let checked: Value = serde_json::from_str(&texts(&output).0).unwrap();
        assert_eq!(checked["results"].as_array().unwrap().len(), 2, "{checked}");
        assert_eq!(checked["results"][0]["profile"], "acme/prod/Admin");
        assert_eq!(checked["results"][1]["profile"], "acme/dev/Admin");
    }
    let output = fob.run(&["check", "prod", "Admin", "--json"]);
    let checked: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(checked["results"].as_array().unwrap().len(), 1, "{checked}");
    assert_eq!(checked["results"][0]["profile"], "acme/prod/Admin");
}

#[tokio::test(flavor = "multi_thread")]
async fn status_says_why_an_integration_is_signed_out_and_how_to_fix_it() {
    let server = MockServer::start().await;
    let fob = Fob::new("status-reason").with_server(&server);
    let mut config = portal_config("acme");
    config.push_str("\n[integrations.fresh]\ntype = \"github\"\nusername = \"alice\"\n");
    config.push_str("\n[integrations.legacy]\ntype = \"github\"\nusername = \"bob\"\n");
    fob.write_config(&config);
    fob.sign_in("acme");
    // Write a legacy entry in an older shape that cannot be decoded.
    let legacy_secret = fob.secret("github/legacy/token");
    std::fs::create_dir_all(legacy_secret.parent().unwrap()).unwrap();
    std::fs::write(&legacy_secret, r#"{"token":"gho_old"}"#).unwrap();

    // Table output distinguishes never-signed-in from older-release entries
    // and names the fix command for both.
    let (stdout, _) = fob.ok(&["status"]);
    assert!(
        stdout.contains("signed out (never signed in; run `fob login fresh`)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("signed out (stored by an older release; run `fob login legacy`)"),
        "{stdout}"
    );

    // JSON output carries `reason` and `run` on signed-out integrations only.
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let integrations = body["integrations"].as_array().unwrap();
    let acme = integrations.iter().find(|i| i["name"] == "acme").unwrap();
    assert_eq!(acme["signed_in"], true, "{acme}");
    assert!(acme.get("reason").is_none(), "{acme}");
    assert!(acme.get("run").is_none(), "{acme}");

    let fresh = integrations.iter().find(|i| i["name"] == "fresh").unwrap();
    assert_eq!(fresh["signed_in"], false, "{fresh}");
    assert_eq!(fresh["reason"], "never_signed_in", "{fresh}");
    assert_eq!(fresh["run"], "fob login fresh", "{fresh}");

    let legacy = integrations.iter().find(|i| i["name"] == "legacy").unwrap();
    assert_eq!(legacy["signed_in"], false, "{legacy}");
    assert_eq!(legacy["reason"], "older_release", "{legacy}");
    assert_eq!(legacy["run"], "fob login legacy", "{legacy}");

    // An integration that synced was signed in once: after its sign-in is
    // gone it is signed out, not "never signed in".
    mount_portal(&server, &[("111111111111", "prod")]).await;
    fob.ok(&["sync", "acme"]);
    fob.ok(&["logout", "acme"]);
    let (stdout, _) = fob.ok(&["status"]);
    assert!(
        stdout.contains("acme    aws-sso  signed out (run `fob login acme`), 1 profile"),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let acme = &body["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "acme")
        .unwrap();
    assert_eq!(acme["signed_in"], false, "{acme}");
    assert_eq!(acme["reason"], "signed_out", "{acme}");
    assert_eq!(acme["run"], "fob login acme", "{acme}");

    // A session fob dropped because the provider ended it says so, and
    // every later command repeats why.
    let ended = fob.root.join("state").join("omnifob").join("ended");
    std::fs::create_dir_all(&ended).unwrap();
    std::fs::write(
        ended.join("acme.json"),
        r#"{"detected_at":"2026-01-01T00:00:00Z","reason":"the IAM Identity Center session for 'acme' has ended"}"#,
    )
    .unwrap();
    let (stdout, _) = fob.ok(&["status"]);
    assert!(
        stdout.contains("signed out (session ended, found "),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let acme = body["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "acme")
        .unwrap();
    assert_eq!(acme["reason"], "session_expired", "{acme}");
    let error = error_line(&fob.run_as_agent(&["exec", "acme/prod/Admin", "--", "true"]));
    assert_eq!(error["code"], "login_required", "{error}");
    assert_eq!(
        error["message"],
        "getting credentials for acme/prod/Admin: the IAM Identity Center session for 'acme' has ended; run `fob login acme`",
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn warnings_format_as_fob_warning_and_appear_in_json_output() {
    let server = MockServer::start().await;
    let fob = Fob::new("warnings").with_server(&server);
    let mut config = portal_config("acme");
    config.push_str("\n[integrations.old]\ntype = \"github\"\nusername = \"octocat\"\n");
    config.push_str(&format!("\n{}", portal_config("other")));
    fob.write_config(&config);
    fob.sign_in("acme");
    // Write a keychain entry in an older shape that cannot be decoded.
    let old_secret = fob.secret("github/old/token");
    std::fs::create_dir_all(old_secret.parent().unwrap()).unwrap();
    std::fs::write(&old_secret, r#"{"token":"gho_old"}"#).unwrap();
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    // Default stderr format: `fob: warning: ...` with no Rust module path.
    let (stdout, stderr) = fob.ok(&["status", "--json"]);
    assert!(
        stderr.contains("fob: warning: ignoring keychain entry 'github/old/token'"),
        "{stderr}"
    );
    assert!(!stderr.contains("WARN omnifob_core::"), "{stderr}");
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let warnings = body["warnings"].as_array().unwrap();
    let old_warn = warnings
        .iter()
        .find(|w| {
            w["message"]
                .as_str()
                .is_some_and(|m| m.contains("github/old/token"))
        })
        .unwrap_or_else(|| panic!("expected warning for github/old/token in {body}"));
    assert_eq!(old_warn["integration"], "old");
    assert_eq!(old_warn["run"], "fob login old");

    // With `OMNIFOB_LOG`, debugging output keeps the tracing target format
    // while `--json` still captures the warnings.
    let output = fob
        .command(&["status", "--json"])
        .env("OMNIFOB_LOG", "warn")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("omnifob_core::store"), "{stderr}");
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| { w["integration"] == "old" && w["run"] == "fob login old" }),
        "{body}"
    );

    // Also those that `OMNIFOB_LOG` does not show.
    let output = fob
        .command(&["status", "--json"])
        .env("OMNIFOB_LOG", "off")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert_eq!(stderr, "");
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert!(!body["warnings"].as_array().unwrap().is_empty(), "{body}");

    // `fob sync --json` reports synced integrations and warnings.
    let (stdout, stderr) = fob.ok(&["sync", "acme", "--json"]);
    assert!(!stderr.contains("fob: acme: 1 profile"), "{stderr}");
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["integrations"][0]["name"], "acme", "{body}");
    assert_eq!(body["integrations"][0]["profiles"], 1, "{body}");
    assert!(body["warnings"].is_array(), "{body}");

    // `fob list --json` wraps profiles and includes skipped-integration warnings.
    let (stdout, stderr) = fob.ok(&["list", "--json"]);
    assert!(
        stderr.contains("fob: warning: skipping 'other': not signed in (`fob login other`)"),
        "{stderr}"
    );
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "acme/dev/Admin"),
        "{body}"
    );
    assert!(
        body["warnings"].as_array().unwrap().iter().any(|w| {
            w["integration"] == "other"
                && w["run"] == "fob login other"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("skipping 'other'"))
        }),
        "{body}"
    );

    // `fob check --json` wraps results and includes warnings.
    let output = fob.run(&["check", "--json"]);
    let (stdout, _) = texts(&output);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["results"].as_array().unwrap().len(), 3, "{body}");
    assert!(
        body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| { w["integration"] == "old" && w["run"] == "fob login old" }),
        "{body}"
    );
}

fn synthetic_command_integration(root: &std::path::Path, name: &str, var: &str) -> String {
    #[cfg(unix)]
    let cmd = {
        let _ = root;
        format!(r#"["printf", "%s", '{{"env":{{"{var}":"synthetic"}}}}']"#)
    };
    #[cfg(windows)]
    let cmd = {
        let file = root.join(format!("{name}.json"));
        std::fs::write(&file, format!(r#"{{"env":{{"{var}":"synthetic"}}}}"#)).unwrap();
        format!(r#"["cmd", "/c", "type", '{}']"#, file.display())
    };
    format!("[integrations.{name}]\ntype = \"command\"\nname = \"helper\"\ncommand = {cmd}\n")
}

/// `fob check` obtains one active discovery view before classifying multiple
/// arguments, skips discovery on the fast path when every ID is already an
/// exact active match, keeps integration-only checks free of profile
/// discovery, enforces agent authorization on every checked profile, and
/// recovers on the next invocation once a failing integration comes back.
#[tokio::test(flavor = "multi_thread")]
async fn check_resolves_all_arguments_against_one_discovery() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let server = MockServer::start().await;
    let fob = Fob::new("check-single-discovery").with_server(&server);

    // 1. Cold empty state: two command integrations checked together pass on
    //    the first run and match the warm second run (human and agent modes).
    let two_cmds = format!(
        "{}\n{}",
        synthetic_command_integration(&fob.root, "c1", "SYNTH_ONE"),
        synthetic_command_integration(&fob.root, "c2", "SYNTH_TWO"),
    );
    fob.write_config(&two_cmds);

    for (run_idx, run) in [Fob::run, Fob::run, Fob::run_as_agent]
        .into_iter()
        .enumerate()
    {
        let output = run(
            &fob,
            &["check", "c1/default/helper", "c2/default/helper", "--json"],
        );
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "run {run_idx}: {stderr}");
        let body: Value = serde_json::from_str(&stdout).unwrap();
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "run {run_idx}: {body}");
        assert_eq!(results[0]["profile"], "c1/default/helper");
        assert_eq!(results[0]["ok"], true);
        assert_eq!(results[1]["profile"], "c2/default/helper");
        assert_eq!(results[1]["ok"], true);
    }

    // Duplicates and requested output order are preserved.
    let output = fob.run(&[
        "check",
        "c2/default/helper",
        "c1/default/helper",
        "c2/default/helper",
        "--json",
    ]);
    assert!(output.status.success(), "{}", texts(&output).1);
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let ids: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["profile"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "c2/default/helper",
            "c1/default/helper",
            "c2/default/helper"
        ]
    );

    // 2. Warm profiles (c1..c8) plus an unrelated signed-in SSO integration
    //    failing discovery with HTTP 400.
    let mut eight_cmds = String::new();
    for i in 1..=8 {
        eight_cmds.push_str(&synthetic_command_integration(
            &fob.root,
            &format!("c{i}"),
            &format!("SYNTH_{i}"),
        ));
        eight_cmds.push('\n');
    }
    fob.write_config(&eight_cmds);
    fob.ok(&["sync"]);

    let with_broken = format!("{eight_cmds}\n{}", portal_config("broken"));
    fob.write_config(&with_broken);
    fob.sign_in("broken");

    let failing_discovery = Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .respond_with(ResponseTemplate::new(400).set_body_string("bad request"))
        .mount_as_scoped(&server)
        .await;

    let discovery_requests = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/assignment/accounts")
            .count()
    };

    // Fast path: 1, 2, and 8 warm exact IDs make zero discovery requests to
    // the unrelated failing integration, in both human and agent modes.
    for count in [1usize, 2, 8] {
        let mut args = vec!["check".to_string()];
        for i in 1..=count {
            args.push(format!("c{i}/default/helper"));
        }
        args.push("--json".to_string());
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        for run in [Fob::run, Fob::run_as_agent] {
            let output = run(&fob, &arg_refs);
            let (stdout, stderr) = texts(&output);
            assert!(output.status.success(), "count {count}: {stderr}");
            let body: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(body["results"].as_array().unwrap().len(), count, "{body}");
        }
    }
    assert_eq!(discovery_requests().await, 0);

    // Integration-only path stays free of profile discovery.
    let output = fob.run(&["check", "--integration", "c1", "--json"]);
    assert!(output.status.success(), "{}", texts(&output).1);
    assert_eq!(discovery_requests().await, 0);

    // 3. Partly synced: adding a cold integration c9 runs discovery once per
    //    invocation (1 request to `broken`, not 2) and succeeds for both IDs.
    let with_c9 = format!(
        "{with_broken}\n{}",
        synthetic_command_integration(&fob.root, "c9", "SYNTH_9")
    );
    fob.write_config(&with_c9);
    let output = fob.run(&["check", "c1/default/helper", "c9/default/helper", "--json"]);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["results"].as_array().unwrap().len(), 2, "{body}");
    assert_eq!(body["results"][0]["profile"], "c1/default/helper");
    assert_eq!(body["results"][1]["profile"], "c9/default/helper");
    assert_eq!(discovery_requests().await, 1);

    // 4. Removed profile: removing c9 from config makes it fail selection with
    //    at most one discovery attempt and reports the skipped integration.
    fob.write_config(&with_broken);
    let output = fob.run(&["check", "c1/default/helper", "c9/default/helper", "--json"]);
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success());
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("no profile matches"), "{stderr}");
    assert!(stderr.contains("skipping 'broken'"), "{stderr}");
    assert_eq!(discovery_requests().await, 2);

    // 5. Agent authorization applies to every checked profile in a multi-ID
    //    check, even on the warm fast path.
    let with_agent_rule = format!("{with_broken}\n[agent]\nprofiles = [\"c1/*\"]\n");
    fob.write_config(&with_agent_rule);
    let output = fob.run_as_agent(&["check", "c1/default/helper", "c2/default/helper", "--json"]);
    assert!(!output.status.success());
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("not_open_to_agents"), "{stderr}");
    assert_eq!(discovery_requests().await, 2);

    // 6. Recovery on the next invocation (no negative cache): once `broken`
    //    succeeds, checking its profile discovers and attempts it immediately.
    drop(failing_discovery);
    mount_portal(&server, &[("111111111111", "prod")]).await;
    fob.write_config(&with_broken);
    let output = fob.run(&["check", "broken/prod/Admin", "--json"]);
    let (stdout, _) = texts(&output);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["results"][0]["profile"], "broken/prod/Admin", "{body}");
    assert_eq!(discovery_requests().await, 3);
    // Credential fetch happened separately from discovery.
    let cred_requests = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/federation/credentials")
        .count();
    assert_eq!(cred_requests, 1);
}
