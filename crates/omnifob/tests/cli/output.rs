//! Help, version, status and warnings, for people and as JSON.

use std::path::Path;

use serde_json::{Value, json};
use wiremock::MockServer;

#[cfg(unix)]
use crate::support::Terminal;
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

/// A sign-in that cannot be read hides none of the others, is not called
/// signed out, and fails the command.
#[test]
fn status_shows_the_rest_when_a_sign_in_cannot_be_read() {
    let fob = Fob::new("status-unreadable");
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);
    std::fs::create_dir_all(fob.secret("aws-sso/acme/token")).unwrap();
    fob.sign_in("other");

    let output = fob.run(&["status", "--json"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("the sign-in of acme"), "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    let (acme, other) = (&status["integrations"][0], &status["integrations"][1]);
    assert_eq!(acme["signed_in"], Value::Null, "{acme}");
    assert!(acme.get("reason").is_none(), "{acme}");
    let state = acme["state"].as_str().unwrap();
    assert!(state.starts_with("cannot be read: "), "{acme}");
    assert_eq!(other["signed_in"], true, "{other}");

    // Alone, or when none can be read, the error is all there is to say.
    assert!(!fob.fails(&["status", "acme"]).contains("could not read"));
    fob.write_config(&portal_config("acme"));
    let output = fob.run(&["status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

/// JSON holds only Unicode: a config file whose path is not is refused, and
/// the path of a skill, which is only shown, is not worth failing for.
#[cfg(target_os = "linux")]
#[test]
fn paths_that_are_not_unicode_do_not_break_json() {
    use std::os::unix::ffi::OsStringExt;
    let fob = Fob::new("not-unicode");
    fob.write_config("");
    let odd = |name: &[u8]| {
        fob.root
            .join(std::ffi::OsString::from_vec([name, b"\xff"].concat()))
    };
    let config = odd(b"config");
    std::fs::write(&config, portal_config("acme")).unwrap();
    for args in [
        &["config", "check", "--json"][..],
        &["status", "--json"],
        &["sync", "--json"],
    ] {
        let output = fob.command(args).env("OMNIFOB_CONFIG", &config).output();
        let output = output.unwrap();
        let (stdout, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            format!("{stdout}{stderr}").contains("not valid Unicode"),
            "{args:?}: {stdout}{stderr}"
        );
        if args[0] == "config" {
            let error: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(error["code"], "config_invalid", "{error}");
        }
    }
    let link = fob.root.join("link.toml");
    std::os::unix::fs::symlink(&config, &link).unwrap();
    std::fs::write(
        &config,
        "[integrations.h]\ntype = \"command\"\ncommand = [\"false\"]\n",
    )
    .unwrap();
    fob.ok(&["--config", link.to_str().unwrap(), "sync"]);

    let claude = odd(b"claude");
    let skill = claude.join("skills/omnifob");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: omnifob\nmetadata:\n  fob-version: \"0.1.0\"\n---\n",
    )
    .unwrap();
    let mut status = fob.command(&["status", "--json"]);
    let output = status.env("CLAUDE_CONFIG_DIR", &claude).output().unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["skills"][0]["fob_version"], "0.1.0", "{status}");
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
    let with_agent_rule = format!("{with_broken}\n[agent]\nprofiles = [\"c1/*/*\"]\n");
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

/// Editing or removing the config file mid-command does not alter `two_step`,
/// `start`, `wait`, `run`, exit code 3, or the final `fob-error:` line in
/// `check --json`, partial `sync --json`, or alternate `--config` runs; a
/// failure before parsing classifies cleanly without reloading.
#[tokio::test(flavor = "multi_thread")]
async fn error_classification_uses_the_loaded_config_snapshot() {
    use std::path::PathBuf;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    struct MutateConfig {
        config_path: PathBuf,
        replacement: String,
        body: Value,
    }

    impl wiremock::Respond for MutateConfig {
        fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
            std::fs::write(&self.config_path, &self.replacement).unwrap();
            ResponseTemplate::new(200).set_body_json(&self.body)
        }
    }

    let server = MockServer::start().await;
    let fob = Fob::new("classify-loaded-config").with_server(&server);
    let alt_config = fob.root.join("alt-config.toml");

    // Initial snapshot:
    // - `mutator`: signed-in token whose verify call rewrites the config file
    // - `sso`: signed-out aws-sso (two_step = true)
    // - `tok`: signed-out token (two_step = false)
    // - `own_gh`: signed-out GitHub own app without client_id (two_step = false)
    let initial_check_cfg = format!(
        r#"[integrations.mutator]
type = "token"
verify_url = "{}/verify"

[integrations.mutator.secrets]
token = ["MUTATOR_TOKEN"]

[integrations.sso]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.tok]
type = "token"
preset = "hetzner"

[integrations.own_gh]
type = "github"
username = "octocat"
oauth_app = "own"
"#,
        server.uri()
    );
    // Mid-command mutation flips every integration's two-step capability.
    let flipped_cfg = r#"
[integrations.sso]
type = "token"
preset = "hetzner"

[integrations.tok]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.own_gh]
type = "github"
username = "octocat"
oauth_app = "own"
client_id = "app-1"
"#;

    std::fs::write(&alt_config, &initial_check_cfg).unwrap();
    let login_mock = Mock::given(method("GET"))
        .and(path("/verify"))
        .respond_with(ResponseTemplate::new(200))
        .mount_as_scoped(&server)
        .await;
    let login_out = fob.run_with_stdin(
        &[
            "--config",
            alt_config.to_str().unwrap(),
            "login",
            "mutator",
            "--token-stdin",
        ],
        "tok-1\n",
    );
    assert!(login_out.status.success(), "{}", texts(&login_out).1);
    drop(login_mock);

    let verify_mock = Mock::given(method("GET"))
        .and(path("/verify"))
        .respond_with(MutateConfig {
            config_path: alt_config.clone(),
            replacement: flipped_cfg.to_string(),
            body: json!({ "ok": true }),
        })
        .mount_as_scoped(&server)
        .await;

    let output = fob.run(&[
        "--config",
        alt_config.to_str().unwrap(),
        "check",
        "--integration",
        "mutator",
        "--integration",
        "sso",
        "--integration",
        "tok",
        "--integration",
        "own_gh",
        "--json",
    ]);
    // Every failure is LoginRequired -> exit 3.
    assert_eq!(output.status.code(), Some(3), "{:?}", texts(&output));
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 4, "{body}");
    assert_eq!(results[0]["ok"], true);

    // Every failed row reflects the ORIGINAL loaded snapshot, not flipped_cfg.
    assert_eq!(results[1]["integration"], "sso");
    assert_eq!(results[1]["code"], "login_required");
    assert_eq!(results[1]["two_step"], true);
    assert_eq!(results[1]["start"], "fob login sso --start --json");
    assert_eq!(results[1]["wait"], "fob login sso --wait");
    assert_eq!(results[1]["run"], "fob login sso");

    assert_eq!(results[2]["integration"], "tok");
    assert_eq!(results[2]["code"], "login_required");
    assert_eq!(results[2]["two_step"], false);
    assert!(results[2].get("start").is_none());
    assert!(results[2].get("wait").is_none());
    assert_eq!(results[2]["run"], "fob login tok");

    assert_eq!(results[3]["integration"], "own_gh");
    assert_eq!(results[3]["code"], "login_required");
    assert_eq!(results[3]["two_step"], false);
    assert!(results[3].get("start").is_none());
    assert!(results[3].get("wait").is_none());
    assert_eq!(results[3]["run"], "fob login own_gh");

    // Confirm the mock actually rewrote the config file mid-command.
    assert_eq!(std::fs::read_to_string(&alt_config).unwrap(), flipped_cfg);
    drop(verify_mock);

    // Partial sync: `sso_ok` succeeds (and its account-list mock overwrites
    // the config file with broken TOML), while `sso_out` (two_step = true)
    // and `gcp_out` (two_step = false) fail with LoginRequired.
    let partial_sync_cfg = format!(
        r#"{}

[integrations.sso_out]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.gcp_out]
type = "gcp"
"#,
        portal_config("sso_ok")
    );
    fob.write_config(&partial_sync_cfg);
    fob.sign_in("sso_ok");

    let accounts_mock = Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .respond_with(MutateConfig {
            config_path: fob.config_file(),
            replacement: "not valid toml = [".to_string(),
            body: json!({
                "accountList": [{ "accountId": "111111111111", "accountName": "prod" }]
            }),
        })
        .mount_as_scoped(&server)
        .await;
    let roles_mock = Mock::given(method("GET"))
        .and(path("/assignment/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roleList": [{ "roleName": "Admin", "accountId": "111111111111" }]
        })))
        .mount_as_scoped(&server)
        .await;

    let output = fob.run_as_agent(&["sync", "--json"]);
    assert_eq!(output.status.code(), Some(3), "{:?}", texts(&output));
    let (stdout, stderr) = texts(&output);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["integrations"][0]["name"], "sso_ok", "{body}");
    let failures = body["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2, "{body}");
    let gcp_row = failures
        .iter()
        .find(|f| f["integration"] == "gcp_out")
        .unwrap();
    let sso_row = failures
        .iter()
        .find(|f| f["integration"] == "sso_out")
        .unwrap();
    assert_eq!(sso_row["two_step"], true, "{sso_row}");
    assert_eq!(sso_row["start"], "fob login sso_out --start --json");
    assert_eq!(sso_row["wait"], "fob login sso_out --wait");
    assert_eq!(sso_row["run"], "fob login sso_out");
    assert_eq!(gcp_row["two_step"], false, "{gcp_row}");
    assert!(gcp_row.get("start").is_none());
    assert!(gcp_row.get("wait").is_none());
    assert_eq!(gcp_row["run"], "fob login gcp_out");

    // The final agent `fob-error:` line also reflects the loaded snapshot
    // despite the config file on disk now holding invalid TOML.
    let error_line = stderr
        .lines()
        .find_map(|l| l.strip_prefix("fob-error: "))
        .expect("expected fob-error line");
    let final_err: Value = serde_json::from_str(error_line).unwrap();
    assert_eq!(final_err["code"], "login_required", "{final_err}");
    let err_failures = final_err["failures"].as_array().unwrap();
    let err_sso = err_failures
        .iter()
        .find(|f| f["integration"] == "sso_out")
        .unwrap();
    let err_gcp = err_failures
        .iter()
        .find(|f| f["integration"] == "gcp_out")
        .unwrap();
    assert_eq!(err_sso["two_step"], true, "{err_sso}");
    assert_eq!(err_sso["start"], "fob login sso_out --start --json");
    assert_eq!(err_gcp["two_step"], false, "{err_gcp}");
    drop((accounts_mock, roles_mock));

    // A failure before parsing (`config check --json` and normal command)
    // classifies as `config_invalid` without two_step hints.
    let output = fob.run_as_agent(&["config", "check", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["code"], "config_invalid");
    assert!(body.get("two_step").is_none());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn list_status_check_and_config_check_use_unified_styling_in_a_terminal() {
    let (fob, _server) = synced_portal("unified-tty").await;
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other"));
    fob.write_config(&config);
    fob.sign_in("other");
    fob.ok(&["sync", "other"]);
    std::fs::remove_file(fob.secret("aws-sso/other/token")).unwrap();

    // 1. `fob list` collapses signed-out multi-profile groups by default, while
    //    `--expand` and filtered queries show every matching literal ID.
    let mut t = Terminal::run(fob.command(&["list"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("fob list --expand", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("● acme  AWS IAM Identity Center")
            && shown.contains("  acme/dev/Admin")
            && shown.contains(
                "○ other  AWS IAM Identity Center  — signed out · 2 profiles · fob list --expand"
            )
            && !shown.contains("other/prod/Admin")
            && shown.contains("· ? marks a guess from the profile's name")
            && !shown.contains("fob: ? marks"),
        "{shown}"
    );

    let mut t = Terminal::run(fob.command(&["list", "--expand"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("other/prod/Admin", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("○ other  AWS IAM Identity Center  — signed out")
            && !shown.contains("fob list --expand")
            && shown.contains("  other/dev/Admin")
            && shown.contains("  other/prod/Admin"),
        "{shown}"
    );

    let mut t = Terminal::run(fob.command(&["list", "other"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("other/prod/Admin", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("○ other  AWS IAM Identity Center  — signed out")
            && !shown.contains("fob list --expand")
            && shown.contains("  other/dev/Admin")
            && shown.contains("  other/prod/Admin"),
        "{shown}"
    );

    // 2. `fob status` uses aligned `Secrets` header, provider display names, state dots, and `· synced` metadata.
    let mut t = Terminal::run(fob.command(&["status"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("other", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("Secrets  ")
            && shown.contains("● acme")
            && shown.contains("○ other")
            && shown.contains("AWS IAM Identity Center")
            && shown.contains("2 profiles · synced ")
            && !shown.contains("Secrets:"),
        "{shown}"
    );

    // 3. `fob check` uses `✓` / `✗` markers with em-dash details instead of `ok   ` / `FAIL `.
    let mut t = Terminal::run(fob.command(&["check"]), 120);
    let status = t.child.wait().unwrap();
    assert_eq!(status.code(), Some(3), "{}", t.text());
    t.wait_for("other", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("✓ acme — session valid for")
            && shown.contains("✗ other — ")
            && !shown.contains("ok   acme")
            && !shown.contains("FAIL other"),
        "{shown}"
    );

    // 4. `fob config check` uses `✓ <path> — <count> integrations`.
    let mut t = Terminal::run(fob.command(&["config", "check"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("2 integrations", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("✓ ") && shown.contains(" — 2 integrations") && !shown.contains("ok   "),
        "{shown}"
    );
}
