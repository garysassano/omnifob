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
