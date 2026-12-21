//! Signing in and out, in one step or two, with or without a terminal.

#[cfg(unix)]
use std::path::Path;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
use crate::support::Terminal;
use crate::support::{
    Fob, START_URL, lines, mount_device_sign_in, mount_portal, portal_config, synced_portal, texts,
};

/// `fob login --start` shows the code and returns, so an agent can pass it
/// on; `--wait` then finishes the sign-in in another process.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_sign_in_starts_and_finishes_in_two_steps() {
    let server = MockServer::start().await;
    let fob = Fob::new("login-two-step").with_server(&server);
    fob.write_config(&format!(
        "{}\n\
         [integrations.tok]\ntype = \"token\"\npreset = \"hetzner\"\n\
         [integrations.gh-pat]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
        portal_config("acme")
    ));
    mount_device_sign_in(&server).await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    let stderr = fob.fails(&["login", "acme", "--wait"]);
    assert!(
        stderr.contains(
            "no device sign-in was started for 'acme'; run `fob login acme --start` first"
        ),
        "{stderr}"
    );
    let output = fob.run_as_agent(&["login", "acme", "--start", "--no-browser"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("https://device.example/?code=ABCD-EFGH"),
        "{stderr}"
    );
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(
        stderr.contains("then run `fob login acme --wait`"),
        "{stderr}"
    );
    assert!(fob.secret("aws-sso/acme/pending").exists());
    assert!(!fob.secret("aws-sso/acme/token").exists());

    // Again with --json: the same, also on stdout for an agent to read.
    let output = fob.run_as_agent(&["login", "acme", "--start", "--no-browser", "--json"]);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let started: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(started["status"], "started", "{stdout}");
    assert_eq!(started["code"], "ABCD-EFGH", "{stdout}");
    assert_eq!(
        started["url"], "https://device.example/?code=ABCD-EFGH",
        "{stdout}"
    );
    assert_eq!(started["wait"], "fob login acme --wait", "{stdout}");
    assert!(
        started["expires_at"].as_str().unwrap().ends_with('Z'),
        "{stdout}"
    );

    let output = fob.run_as_agent(&["login", "acme", "--wait"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("signed in to 'acme'"), "{stderr}");
    assert!(stderr.contains("acme: 1 profile"), "{stderr}");
    assert!(fob.secret("aws-sso/acme/token").exists());
    assert!(!fob.secret("aws-sso/acme/pending").exists());

    // Signed in: both steps keep the sign-in rather than start another.
    for args in [
        &["login", "acme", "--start"][..],
        &["login", "acme", "--wait"],
    ] {
        let (_, stderr) = fob.ok(args);
        assert!(stderr.contains("kept the sign-in of 'acme'"), "{stderr}");
    }
    assert!(!fob.secret("aws-sso/acme/pending").exists());

    // A sign-in started and never finished is forgotten when `--start`
    // keeps the working one, so `--wait` keeps it too instead of failing on
    // the old code.
    let pending = json!({
        "registration": { "client_id": "c", "client_secret": "s", "expires_at": "2099-01-01T00:00:00Z",
                          "start_url": "https://acme.awsapps.com/start", "region": "us-east-1", "scopes": [] },
        "device_code": "old", "interval_secs": 1, "expires_at": "2000-01-01T00:00:00Z"
    });
    fob.put_secret("aws-sso/acme/pending", &pending);
    let (stdout, stderr) = fob.ok(&["login", "acme", "--start", "--json"]);
    assert!(stderr.contains("kept the sign-in of 'acme'"), "{stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({ "integration": "acme", "status": "kept" })
    );
    assert!(!fob.secret("aws-sso/acme/pending").exists());
    fob.put_secret("aws-sso/acme/pending", &pending);
    let (_, stderr) = fob.ok(&["login", "acme", "--wait"]);
    assert!(stderr.contains("kept the sign-in of 'acme'"), "{stderr}");
    assert!(!fob.secret("aws-sso/acme/pending").exists());

    let stderr = fob.fails(&["login", "tok", "--start"]);
    assert!(
        stderr.contains("--start and --wait apply to device sign-ins")
            && stderr.contains("`fob login tok` asks for the token"),
        "{stderr}"
    );
    // GitHub token sign-ins do not use the device flow, even if already signed in.
    fob.put_secret(
        "github/gh-pat/token",
        &json!({ "token": "ghp_test", "login": "octocat", "sign_in": "token" }),
    );
    for args in [
        &["login", "gh-pat", "--start"][..],
        &["login", "gh-pat", "--wait"][..],
    ] {
        let stderr = fob.fails(args);
        assert!(
            stderr.contains("--start and --wait apply to device sign-ins")
                && stderr.contains("signs in with a pasted token"),
            "{args:?}: {stderr}"
        );
    }
    let stderr = fob.fails(&["login", "acme", "--start", "--wait"]);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_signs_in_and_syncs() {
    let server = MockServer::start().await;
    let fob = Fob::new("login").with_server(&server);
    fob.write_config(&portal_config("acme"));
    mount_device_sign_in(&server).await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    // fob creates the store's directory itself.
    assert!(!fob.keyring().exists());
    let (_, stderr) = fob.ok(&["login", "acme", "--device-code", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(stderr.contains("acme: 1 profile"), "{stderr}");
    let token = fob.secret("aws-sso/acme/token");
    assert!(token.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&fob.keyring()), 0o700);
        assert_eq!(mode(&token), 0o600);
    }
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn login_keeps_a_working_sign_in() {
    let server = MockServer::start().await;
    let fob = Fob::new("login-keeps").with_server(&server);
    fob.write_config(&portal_config("acme"));
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    // No sign-in endpoints are mounted, so a new sign-in would fail.
    let (_, stderr) = fob.ok(&["login", "acme", "--device-code", "--no-browser"]);
    assert!(
        stderr.contains("kept the sign-in of 'acme' (session valid for"),
        "{stderr}"
    );
    assert!(!stderr.contains("approve"), "{stderr}");
    assert!(stderr.contains("acme: 1 profile"), "{stderr}");
}

#[test]
fn login_without_a_terminal_needs_the_integration_named() {
    let fob = Fob::new("login-unnamed");
    fob.write_config(&portal_config("acme"));
    for command in ["login", "logout"] {
        let stderr = fob.fails(&[command]);
        assert!(
            stderr.contains(&format!(
                "name an integration: `fob {command} <integration>` (configured: acme)"
            )),
            "{stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn login_force_signs_in_again() {
    let server = MockServer::start().await;
    let fob = Fob::new("login-force").with_server(&server);
    fob.write_config(&portal_config("acme"));
    fob.sign_in("acme");
    mount_device_sign_in(&server).await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    let (_, stderr) = fob.ok(&["login", "acme", "--force", "--device-code", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(!stderr.contains("kept the sign-in"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_replaces_a_sign_in_made_for_another_portal() {
    let server = MockServer::start().await;
    let fob = Fob::new("login-portal").with_server(&server);
    fob.sign_in("acme");
    // The stored session is for START_URL, while the config now points to
    // another portal.
    fob.write_config(&portal_config("acme").replace(START_URL, "https://other.awsapps.com/start"));
    mount_device_sign_in(&server).await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    let (_, stderr) = fob.ok(&["login", "acme", "--device-code", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_integration_not_signed_in_is_mentioned_only_when_it_matters() {
    let (fob, _server) = synced_portal("skipped").await;
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);
    let note = "skipping 'other': not signed in (`fob login other`)";
    let (_, stderr) = fob.ok(&["creds", "acme/prod/Admin", "--format", "credential-process"]);
    assert!(!stderr.contains(note), "{stderr}");
    let (_, stderr) = fob.ok(&["list"]);
    assert!(stderr.contains(note), "{stderr}");
    let stderr = fob.fails(&["creds", "other/x/Admin"]);
    assert!(stderr.contains(note), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_reports_cached_credentials_ended_state_and_warnings() {
    let (fob, server) = synced_portal("logout-outcomes").await;
    let logout_ok = Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount_as_scoped(&server)
        .await;

    // 1. Signed-in logout revokes the remote session and reports signed out.
    let (_, stderr) = fob.ok(&["logout", "acme"]);
    assert!(
        stderr.contains("fob: ended the IAM Identity Center session")
            && stderr.contains("fob: signed out of 'acme'"),
        "{stderr}"
    );
    assert!(!fob.secret("aws-sso/acme/token").exists());

    // 2. Repeating logout reports already signed out rather than an error.
    let (_, stderr) = fob.ok(&["logout", "acme"]);
    assert!(
        stderr.contains("fob: already signed out of 'acme'"),
        "{stderr}"
    );

    // 3. Cached profile credentials without a stored sign-in still report what was cleared.
    fob.sign_in("acme");
    fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let cached = fob.secret("credentials/acme/dev/Admin");
    assert!(cached.exists());
    std::fs::remove_file(fob.secret("aws-sso/acme/token")).unwrap();
    let (_, stderr) = fob.ok(&["logout", "acme"]);
    assert!(
        stderr.contains("fob: signed out of 'acme' (cleared cached credentials)"),
        "{stderr}"
    );
    assert!(!cached.exists());

    // 4. Clearing a stale ended-session note without a sign-in reports what was cleared.
    let ended_dir = fob.root.join("state/omnifob/ended");
    std::fs::create_dir_all(&ended_dir).unwrap();
    let ended_file = ended_dir.join("acme.json");
    std::fs::write(
        &ended_file,
        r#"{"detected_at":"2026-12-20T00:00:00Z","reason":"session expired"}"#,
    )
    .unwrap();
    let (_, stderr) = fob.ok(&["logout", "acme"]);
    assert!(
        stderr.contains("fob: signed out of 'acme' (cleared expired session state)"),
        "{stderr}"
    );
    assert!(!ended_file.exists());

    // 5. Remote revocation failure warns explicitly while still clearing local state.
    drop(logout_ok);
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    fob.sign_in("acme");
    let (_, stderr) = fob.ok(&["logout", "acme"]);
    assert!(
        stderr.contains("could not end the IAM Identity Center session")
            && stderr.contains("fob: signed out of 'acme'"),
        "{stderr}"
    );
    assert!(!fob.secret("aws-sso/acme/token").exists());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn logout_uses_login_ui_styling_in_a_terminal() {
    let (fob, server) = synced_portal("logout-tty").await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    // Signed-in interactive logout prints `✓ Signed out of acme — ended IAM Identity Center session`.
    let mut t = Terminal::run(fob.command(&["logout", "acme"]), 100);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Signed out of", 1);
    let shown = t.text();
    assert!(
        shown.contains("✓")
            && shown.contains("acme")
            && shown.contains("ended IAM Identity Center session"),
        "{shown}"
    );

    // Already signed out prints muted `· Already signed out of acme`.
    let mut t = Terminal::run(fob.command(&["logout", "acme"]), 100);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Already signed out of acme", 1);
    assert!(
        t.text().contains("· Already signed out of acme"),
        "{}",
        t.text()
    );

    // Cached credentials only prints `✓ Signed out of acme — cleared cached credentials`.
    fob.sign_in("acme");
    fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    std::fs::remove_file(fob.secret("aws-sso/acme/token")).unwrap();
    let mut t = Terminal::run(fob.command(&["logout", "acme"]), 100);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("cleared cached credentials", 1);
    assert!(t.text().contains("Signed out of"), "{}", t.text());

    // `fob logout --all` uses consistent interactive formatting across integrations.
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);
    fob.sign_in("acme");
    let mut t = Terminal::run(fob.command(&["logout", "--all"]), 100);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Already signed out of other", 1);
    let shown = t.text();
    assert!(
        shown.contains("✓")
            && shown.contains("Signed out of")
            && shown.contains("· Already signed out of other"),
        "{shown}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn login_kept_sign_in_uses_login_ui_styling_in_a_terminal() {
    let server = MockServer::start().await;
    let fob = Fob::new("login-kept-tty").with_server(&server);
    fob.write_config(&portal_config("acme"));
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    // Ordinary interactive login prints muted `· Already signed in to acme — ...`,
    // the indented `--force` hint, and the styled sync confirmation.
    let mut t = Terminal::run(
        fob.command(&["login", "acme", "--device-code", "--no-browser"]),
        120,
    );
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Synced", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("· Already signed in to acme — session valid for")
            && shown.contains("  Use --force to sign in again")
            && shown.contains("✓ Synced 1 profile for 'acme'")
            && !shown.contains("fob: kept the sign-in"),
        "{shown}"
    );

    // Two-step `--start` keeps the same styling when already signed in.
    let mut t = Terminal::run(fob.command(&["login", "acme", "--start"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Use --force to sign in again", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("· Already signed in to acme — session valid for")
            && shown.contains("  Use --force to sign in again")
            && !shown.contains("fob: kept the sign-in"),
        "{shown}"
    );

    // Providers whose check starts with `signed in as ` drop the redundant prefix.
    let gh_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-oauth-scopes", "gist, read:org, repo, workflow")
                .set_body_json(json!({ "login": "octocat" })),
        )
        .mount(&gh_server)
        .await;
    let gh_fob = Fob::new("login-kept-gh-tty")
        .with_var("OMNIFOB_GITHUB_API", &gh_server.uri())
        .with_var("OMNIFOB_GITHUB_WEB", &gh_server.uri());
    gh_fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"Ov23liTestClientId01\"\n",
    );
    gh_fob.put_secret(
        "github/gh/token",
        &json!({
            "token": "gho_valid",
            "login": "octocat",
            "sign_in": "oauth",
            "client_id": "Ov23liTestClientId01"
        }),
    );
    let mut t = Terminal::run(gh_fob.command(&["login", "gh", "--no-browser"]), 120);
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Synced", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains(
            "· Already signed in to gh — octocat with scopes gist, read:org, repo, workflow"
        ) && shown.contains("  Use --force to sign in again")
            && shown.contains("✓ Synced 1 profile for 'gh'")
            && !shown.contains("signed in as "),
        "{shown}"
    );
}
