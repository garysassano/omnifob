//! Cloudflare: token and browser sign-ins, minted tokens and their revocation.

use serde_json::{Value, json};
#[cfg(unix)]
use wiremock::matchers::body_string_contains;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

#[cfg(unix)]
use crate::support::Terminal;
use crate::support::{FOB, Fob, exec_child, lines, texts};

pub const CF_ACCOUNT: &str = "acct123";

/// The Cloudflare API and dashboard: one account, "Acme", whose bootstrap
/// token `boot` may mint tokens there; each minted token is `minted-<n>`,
/// and exists until it is deleted.
pub async fn mount_cloudflare(server: &MockServer) {
    let no_such_token = || {
        ResponseTemplate::new(404).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 1003, "message": "no such token" }],
        }))
    };
    let minted = std::sync::atomic::AtomicUsize::new(0);
    let live = std::sync::Mutex::new(Vec::<String>::new());
    Mock::given(wiremock::matchers::any())
        .respond_with(move |r: &Request| {
            let p = r.url.path();
            let ok = |result: Value| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "success": true,
                    "errors": [],
                    "messages": [],
                    "result": result,
                    "result_info": { "page": 1, "total_pages": 1 }
                }))
            };
            match (r.method.as_str(), p) {
                ("POST", "/oauth2/token") => ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "oauth-access-2",
                    "token_type": "bearer",
                    "expires_in": 3600,
                    "refresh_token": "oauth-refresh-2",
                    "scope": "account-api-tokens.write workers-scripts.write",
                })),
                ("POST", "/oauth2/revoke") => ResponseTemplate::new(200),
                ("GET", "/accounts") => ok(json!([{ "id": CF_ACCOUNT, "name": "Acme" }])),
                ("GET", "/zones") => ok(json!([])),
                ("GET", p) if p.ends_with("/tokens/permission_groups") => ok(json!([
                    { "id": "g-workers", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"] },
                    { "id": "g-pages", "name": "Pages Write", "scopes": ["com.cloudflare.api.account"] },
                    { "id": "g-dns", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"] },
                ])),
                ("GET", p) if p.ends_with("/tokens/verify") => {
                    ok(json!({ "id": "boot", "status": "active" }))
                }
                ("GET", p) if p.ends_with("/tokens/boot") => ok(json!({
                    "id": "boot",
                    "policies": [{ "resources": { format!("com.cloudflare.api.account.{CF_ACCOUNT}"): "*" } }]
                })),
                ("POST", p) if p.ends_with("/tokens") => {
                    let n = minted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    live.lock().unwrap().push(format!("minted-{n}"));
                    ok(json!({ "id": format!("minted-{n}"), "value": format!("minted-secret-{n}") }))
                }
                ("DELETE", p) if p.contains("/tokens/") => {
                    let id = p.rsplit('/').next().unwrap();
                    let mut live = live.lock().unwrap();
                    let Some(at) = live.iter().position(|t| t == id) else {
                        return no_such_token();
                    };
                    live.remove(at);
                    ok(json!({ "id": id }))
                }
                ("GET", p) if p.contains("/tokens/") => {
                    let id = p.rsplit('/').next().unwrap();
                    if live.lock().unwrap().iter().any(|t| t == id) {
                        ok(json!({ "id": id, "name": "omnifob dev" }))
                    } else {
                        no_such_token()
                    }
                }
                _ => ResponseTemplate::new(404).set_body_json(json!({
                    "success": false,
                    "errors": [{ "code": 7003, "message": format!("no route for {p}") }],
                })),
            }
        })
        .mount(server)
        .await;
}

/// The IDs of the tokens deleted at `server`.
async fn deleted_tokens(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .map(|r| r.url.path().rsplit('/').next().unwrap().to_string())
        .collect()
}

pub fn cloudflare_fob(name: &str, server: &MockServer) -> Fob {
    let fob = Fob::new(name)
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        r#"[integrations.cf]
type = "cloudflare"
sign_in = "token"

[integrations.cf.templates.dev]
permissions = ["Workers Scripts Write"]
"#,
    );
    fob
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cloudflare_token_signs_in_from_stdin_and_mints_per_command() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-token", &server);
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");
    assert!(fob.secret("cloudflare/cf/bootstrap").exists());
    let (stdout, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&stdout), ["cf/acme/dev"]);

    let printed = exec_child(
        &fob,
        "cf/acme/dev",
        &[],
        &["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"],
    );
    assert_eq!(
        printed,
        [
            "CLOUDFLARE_API_TOKEN=minted-secret-1",
            format!("CLOUDFLARE_ACCOUNT_ID={CF_ACCOUNT}").as_str()
        ]
    );
    let (stdout, _) = fob.ok(&["console", "cf/acme/dev", "--print"]);
    assert_eq!(
        stdout.trim(),
        format!("https://dash.cloudflare.com/{CF_ACCOUNT}")
    );

    // `--revoke` mints a token for the command alone and deletes it after,
    // whatever the command's exit status.
    let output = fob.run(&[
        "exec",
        "cf/acme/dev",
        "--revoke",
        "--",
        FOB,
        "nonsense-command",
    ]);
    let (_, stderr) = texts(&output);
    assert!(!output.status.success());
    assert!(
        stderr.contains("fob: revoked the token for cf/acme/dev"),
        "{stderr}"
    );
    assert_eq!(deleted_tokens(&server).await, ["minted-2"]);
    // The cached token was left alone.
    let printed = exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    assert_eq!(printed, ["CLOUDFLARE_API_TOKEN=minted-secret-1"]);

    let (_, stderr) = fob.ok(&["revoke", "cf/acme/dev"]);
    assert!(stderr.contains("cf/acme/dev"), "{stderr}");
    assert_eq!(deleted_tokens(&server).await, ["minted-2", "minted-1"]);
    fob.ok(&["logout", "cf"]);
    assert!(!fob.secret("cloudflare/cf/bootstrap").exists());
}

/// `[agent] auto_revoke` gives each command an agent runs a Cloudflare
/// token of its own, deleted afterwards, even with `--no-cache`; a person's
/// commands keep the cached token.
#[tokio::test(flavor = "multi_thread")]
async fn auto_revoke_mints_and_deletes_a_token_per_agent_command() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-auto-revoke", &server);
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    fob.write_config(&format!("[agent]\nauto_revoke = true\n\n{config}"));
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");
    let printed = exec_child(
        &fob,
        "cf/acme/dev",
        &[("CLAUDECODE", "1")],
        &["CLOUDFLARE_API_TOKEN"],
    );
    assert_eq!(printed, ["CLOUDFLARE_API_TOKEN=minted-secret-1"]);
    assert_eq!(deleted_tokens(&server).await, ["minted-1"]);
    let output = fob.run_as_agent(&["exec", "cf/acme/dev", "--no-cache", "--", "true"]);
    assert!(output.status.success(), "{:?}", texts(&output));
    assert_eq!(deleted_tokens(&server).await, ["minted-1", "minted-2"]);
    let printed = exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    assert_eq!(printed, ["CLOUDFLARE_API_TOKEN=minted-secret-3"]);
    assert_eq!(deleted_tokens(&server).await, ["minted-1", "minted-2"]);
}

/// What goes wrong around a token for one command: without an ID to delete
/// it by, the command never starts; after that, the token is deleted or the
/// failure reported, and the command's own exit status kept.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_one_command_token_is_always_accounted_for() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-one-command", &server);
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    fob.write_config(&format!(
        "[audit]\nenabled = true\n\n[agent]\nauto_revoke = true\n\n{config}"
    ));
    let events = || -> Vec<String> {
        std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["event"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    };
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");

    let output = fob.run(&["exec", "cf/acme/dev", "--revoke", "--", "no-such-command"]);
    assert_eq!(output.status.code(), Some(127));
    assert_eq!(deleted_tokens(&server).await, ["minted-1"]);
    assert_eq!(events(), ["launch", "launch-failed", "revoked"]);

    Mock::given(wiremock::matchers::method("DELETE"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 9109, "message": "not allowed" }],
        })))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let exit_7 = [
        "exec",
        "cf/acme/dev",
        "--revoke",
        "--",
        "sh",
        "-c",
        "exit 7",
    ];
    let output = fob.run(&exit_7);
    let (_, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(7), "{stderr}");
    assert!(
        stderr.contains("fob: warning: could not revoke the token minted-2"),
        "{stderr}"
    );
    assert_eq!(events()[3..], ["launch", "revoke-failed"]);
    fob.ok(&["revoke", "cf/acme/dev"]);
    assert_eq!(deleted_tokens(&server).await.last().unwrap(), "minted-2");

    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true, "errors": [], "result": { "value": "minted-secret" },
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let started = fob.root.join("started");
    let script = format!("echo > '{}'", started.display());
    let args = ["exec", "cf/acme/dev", "--", "sh", "-c", &script];
    let by_hand = ["exec", "cf/acme/dev", "--revoke", "--", "sh", "-c", &script];
    for output in [fob.run_as_agent(&args), fob.run(&by_hand)] {
        let (stdout, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(125), "{stderr}");
        assert!(stderr.contains("may have been created"), "{stderr}");
        assert!(!format!("{stdout}{stderr}").contains("minted-secret"));
        assert!(!started.exists(), "the command ran");
    }
}

/// `fob revoke --all` deletes the user tokens fob minted even when the
/// profile cache that names the accounts is gone, rather than forgetting
/// them while they stay alive.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_everything_survives_a_lost_profile_cache() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-revoke-all", &server);
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");
    exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    std::fs::write(fob.root.join("state/omnifob/profiles.json"), "{").unwrap();
    fob.ok(&["revoke", "--all"]);
    assert_eq!(deleted_tokens(&server).await, ["minted-1"]);

    // Signed out on its own, with a token it cannot delete: not a success.
    fob.ok(&["sync"]);
    exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    std::fs::remove_file(fob.secret("cloudflare/cf/bootstrap")).unwrap();
    let stderr = fob.fails(&["revoke", "--all"]);
    assert!(
        stderr.contains("could not delete the tokens of cf"),
        "{stderr}"
    );
    assert!(
        stderr.contains("invalidated all cached credentials"),
        "{stderr}"
    );
}

/// `fob exec --revoke` deletes the token when fob is stopped with SIGTERM,
/// SIGINT or SIGHUP sent to fob alone, which it passes on to the command,
/// and after Ctrl-C, which the terminal sends to both.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn exec_revokes_the_token_when_stopped() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-signals", &server);
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");
    for (n, signal, group) in [
        (1, libc::SIGTERM, false),
        (2, libc::SIGINT, true),
        (3, libc::SIGINT, false),
        (4, libc::SIGHUP, false),
    ] {
        use std::os::unix::process::CommandExt;
        let started = fob.root.join(format!("started-{n}"));
        let script = format!("echo > '{}'; exec sleep 30", started.display());
        let child = fob
            .command(&["exec", "cf/acme/dev", "--revoke", "--", "sh", "-c", &script])
            .process_group(0)
            // No terminal, as in CI: a signal fob gets is its alone.
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !started.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the command never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let pid = child.id() as libc::pid_t;
        // SAFETY: plain kill(2) calls on the child and its process group.
        unsafe { libc::kill(if group { -pid } else { pid }, signal) };
        let output = child.wait_with_output().unwrap();
        let (_, stderr) = texts(&output);
        assert_eq!(output.status.code(), Some(128 + signal), "{stderr}");
        assert!(
            stderr.contains("fob: revoked the token for cf/acme/dev"),
            "{stderr}"
        );
        assert_eq!(
            deleted_tokens(&server).await.last().map(String::as_str),
            Some(format!("minted-{n}").as_str())
        );
    }
}

/// `fob exec` exits with the command's whole 32-bit exit code on Windows,
/// after revoking the token when it waits to, and with 127 for a command
/// that is not found.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn exec_keeps_windows_exit_codes_above_255() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-exit-code", &server);
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");
    for code in [255, 256, 1000] {
        let exit = format!("exit {code}");
        for revoke in [true, false] {
            let mut args = vec!["exec", "cf/acme/dev"];
            if revoke {
                args.push("--revoke");
            }
            args.extend(["--", "cmd", "/c", &exit]);
            let output = fob.command(&args).output().unwrap();
            let (_, stderr) = texts(&output);
            assert_eq!(output.status.code(), Some(code), "{args:?}: {stderr}");
            assert_eq!(
                stderr.contains("fob: revoked the token"),
                revoke,
                "{stderr}"
            );
        }
    }
    for revoke in [true, false] {
        let mut args = vec!["exec", "cf/acme/dev"];
        if revoke {
            args.push("--revoke");
        }
        args.extend(["--", "fob-e2e-no-such-command"]);
        let output = fob.command(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(127), "{args:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cloudflare_templates_are_listed_and_added() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("cf-templates", &server);
    fob.ok_with_stdin(&["login", "cf", "--token-stdin"], "boot-secret\n");

    let (stdout, _) = fob.ok(&["cf", "permissions", "cf"]);
    assert!(
        stdout.contains("Workers Scripts Write") && stdout.contains("Pages Write"),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["cf", "permissions", "cf", "pages"]);
    assert!(
        stdout.contains("Pages Write") && !stdout.contains("Workers"),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["cf", "templates", "cf"]);
    assert!(
        stdout.contains("dev") && stdout.contains("Workers Scripts Write"),
        "{stdout}"
    );
    // Both as JSON, for scripts and agents.
    let (stdout, _) = fob.ok(&["cf", "permissions", "cf", "pages", "--json"]);
    let permissions: Value = serde_json::from_str(&stdout).unwrap();
    let names: Vec<&str> = permissions
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Pages Write"], "{permissions}");
    assert!(permissions[0]["id"].is_string(), "{permissions}");
    let (stdout, _) = fob.ok(&["cf", "templates", "cf", "--json"]);
    let templates: Value = serde_json::from_str(&stdout).unwrap();
    let dev = templates
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "dev")
        .unwrap_or_else(|| panic!("{templates}"));
    assert!(
        dev["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("Workers Scripts Write")),
        "{dev}"
    );

    let stderr = fob.fails(&["cf", "add-template", "cf", "site", "-p", "No Such Write"]);
    assert!(stderr.contains("No Such Write"), "{stderr}");
    fob.ok(&[
        "cf",
        "add-template",
        "cf",
        "site",
        "-p",
        "Pages Write",
        "--optional",
        "DNS Write",
        "--ttl",
        "30m",
    ]);
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    let omnifob_core::Integration::Cloudflare(cf) = &config.integrations["cf"] else {
        panic!("{:?}", config.integrations.keys());
    };
    let site = &cf.templates["site"];
    assert_eq!(site.permissions, ["Pages Write"]);
    assert_eq!(site.optional, ["DNS Write"]);
    // The new template is a profile at once, and a second one of that name
    // needs --replace.
    let (stdout, _) = fob.ok(&["list", "cf", "site"]);
    assert_eq!(lines(&stdout), ["cf/acme/site"]);
    // A token that would need minting again at once is refused before any
    // call, as `ttl` in the config is.
    let stderr = fob.fails(&["creds", "cf/acme/site", "--ttl", "5m"]);
    assert!(
        stderr.contains("--ttl must be longer than 5m for Cloudflare tokens"),
        "{stderr}"
    );
    let stderr = fob.fails(&["cf", "add-template", "cf", "site", "-p", "Pages Write"]);
    assert!(stderr.contains("--replace"), "{stderr}");
    fob.ok(&[
        "cf",
        "add-template",
        "cf",
        "site",
        "-p",
        "Workers Scripts Write",
        "--replace",
    ]);
    let (stdout, _) = fob.ok(&["cf", "templates", "cf"]);
    assert!(
        stdout.contains("site (1h): Workers Scripts Write\n"),
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cloudflare_browser_sign_in_mints_and_signs_out() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = Fob::new("cf-oauth")
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        r#"[integrations.cf]
type = "cloudflare"
client_id = "client-1"

[integrations.cf.templates.dev]
permissions = ["Workers Scripts Write"]
"#,
    );
    let stderr = fob.fails(&["login", "cf", "--token-stdin"]);
    assert!(stderr.contains("it takes no token"), "{stderr}");
    // As `fob login` leaves it, with an access token that has expired.
    fob.put_secret(
        "cloudflare/cf/oauth",
        &json!({
            "access_token": "oauth-access-1",
            "expires_at": "2000-01-01T00:00:00Z",
            "refresh_token": "oauth-refresh-1",
            "scopes": ["account-api-tokens.write", "workers-scripts.write"],
            "client_id": "client-1",
        }),
    );
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&stdout), ["cf/acme/dev"]);
    let printed = exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    assert_eq!(printed, ["CLOUDFLARE_API_TOKEN=minted-secret-1"]);
    // The access token was renewed, and minting used the new one.
    let requests = server.received_requests().await.unwrap();
    let mint = requests
        .iter()
        .find(|r| r.method.as_str() == "POST" && r.url.path().ends_with("/tokens"))
        .unwrap();
    assert_eq!(
        mint.headers.get("authorization").unwrap(),
        "Bearer oauth-access-2"
    );
    let (stdout, _) = fob.ok(&["console", "cf/acme/dev", "--print"]);
    assert_eq!(
        stdout.trim(),
        format!("https://dash.cloudflare.com/{CF_ACCOUNT}")
    );

    fob.ok(&["logout", "cf"]);
    assert!(!fob.secret("cloudflare/cf/oauth").exists());
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.iter().any(|r| r.url.path() == "/oauth2/revoke"),
        "the sign-in was not revoked"
    );
}

/// `fob remove` ends the session last: a token it could not delete can only
/// be deleted with that session, so the next try needs it.
#[tokio::test(flavor = "multi_thread")]
async fn remove_keeps_the_session_while_a_minted_token_is_left() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = Fob::new("cf-remove")
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        r#"[integrations.cf]
type = "cloudflare"
client_id = "client-1"

[integrations.cf.templates.dev]
permissions = ["Workers Scripts Write"]
"#,
    );
    fob.put_secret(
        "cloudflare/cf/oauth",
        &json!({
            "access_token": "oauth-access-1",
            "expires_at": "2100-01-01T00:00:00Z",
            "refresh_token": "oauth-refresh-1",
            "scopes": ["account-api-tokens.write", "workers-scripts.write"],
            "client_id": "client-1",
        }),
    );
    fob.ok(&["sync"]);
    exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    let revoked = async || {
        let requests = server.received_requests().await.unwrap();
        let revoked = requests.iter().filter(|r| r.url.path() == "/oauth2/revoke");
        revoked.count()
    };

    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 9109, "message": "not now" }],
        })))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let stderr = fob.fails(&["remove", "cf", "--yes"]);
    assert!(
        stderr.contains("could not delete minted tokens") && stderr.contains("kept 'cf'"),
        "{stderr}"
    );
    assert_eq!(revoked().await, 0);
    assert!(fob.secret("cloudflare/cf/oauth").exists());

    fob.ok(&["remove", "cf", "--yes"]);
    assert_eq!(deleted_tokens(&server).await.last().unwrap(), "minted-1");
    // The refresh token and the access token.
    assert_eq!(revoked().await, 2);
    assert!(!fob.secret("cloudflare/cf/oauth").exists());
}

/// A later consent that leaves an account out takes its profiles away at
/// the next sync. A token minted in it stays tracked with its account, so
/// `revoke --all` still deletes it there.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_consent_with_fewer_accounts_drops_their_profiles() {
    let server = MockServer::start().await;
    let both_accounts = Mock::given(method("GET"))
        .and(path("/accounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "result": [
                { "id": CF_ACCOUNT, "name": "Acme" },
                { "id": "acct-two", "name": "Two" },
            ],
            "result_info": { "page": 1, "total_pages": 1 },
        })))
        .with_priority(1);
    let granted = both_accounts.mount_as_scoped(&server).await;
    mount_cloudflare(&server).await;
    let fob = Fob::new("cf-fewer")
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        "[integrations.cf]\ntype = \"cloudflare\"\nclient_id = \"client-1\"\n\
         [integrations.cf.templates.dev]\npermissions = [\"Workers Scripts Write\"]\n",
    );
    fob.put_secret(
        "cloudflare/cf/oauth",
        &json!({
            "access_token": "oauth-access-1",
            "expires_at": "2100-01-01T00:00:00Z",
            "refresh_token": "oauth-refresh-1",
            "scopes": ["account-api-tokens.write", "workers-scripts.write"],
            "client_id": "client-1",
        }),
    );
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&stdout), ["cf/acme/dev", "cf/two/dev"]);
    let printed = exec_child(&fob, "cf/two/dev", &[], &["CLOUDFLARE_ACCOUNT_ID"]);
    assert_eq!(printed, ["CLOUDFLARE_ACCOUNT_ID=acct-two"]);

    // Signed in again with Two left out.
    drop(granted);
    let (_, stderr) = fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&stdout), ["cf/acme/dev"], "{stderr}");
    let stderr = fob.fails(&["exec", "cf/two/dev", "--", "true"]);
    assert!(stderr.contains("no profile matches"), "{stderr}");
    let (_, stderr) = fob.ok(&["revoke", "--all"]);
    assert!(stderr.contains("deleted 1 token(s)"), "{stderr}");
    let deleted: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(deleted, ["/accounts/acct-two/tokens/minted-1"]);
}

/// Over SSH, a Cloudflare sign-in is finished with the address the browser
/// on another device ended on, which appears nowhere.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_cloudflare_sign_in_is_finished_from_another_device() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = Fob::new("cf-paste")
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        "[integrations.cf]\ntype = \"cloudflare\"\nclient_id = \"client-1\"\n\
         [integrations.cf.templates.dev]\npermissions = [\"Workers Scripts Write\"]\n",
    );
    let exchanges = async || {
        let requests = server.received_requests().await.unwrap();
        let sent = requests.iter().filter(|r| r.url.path() == "/oauth2/token");
        sent.count()
    };
    let over_ssh = || {
        let mut command = fob.command(&["login", "cf"]);
        command.env("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22");
        command
    };
    let redirect =
        |state: &str, rest: &str| format!("http://localhost:8977/callback?state={state}&{rest}");

    // Without a terminal the flag has nowhere to take the address.
    let stderr = fob.fails(&["login", "cf", "--device-code"]);
    assert!(stderr.contains("no terminal"), "{stderr}");

    // Switching from this machine's browser keeps the link and frees the port.
    if !omnifob_core::oauth::browser_is_elsewhere() {
        let mut command = fob.command(&["login", "cf", "--no-browser"]);
        command.env("BROWSER", "true");
        let mut terminal = Terminal::run(command, 100);
        terminal.wait_for("Ctrl+C", 1);
        let state = terminal.link_value("state");
        terminal.type_in("d");
        terminal.wait_for("Paste the whole address", 1);
        // Dropping the callback future signals the blocking listener.
        // The paste prompt can render before its next cancellation poll.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let _port = loop {
            match std::net::TcpListener::bind(("127.0.0.1", 8977)) {
                Ok(listener) => break listener,
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(e) => panic!("the callback port was not released: {e}"),
            }
        };
        terminal.paste(&redirect(&state, "error=access_denied"));
        assert!(!terminal.child.wait().unwrap().success());
        terminal.wait_for("declined at Cloudflare", 1);
    }

    // Declined, then cancelled: the terminal is left as it was.
    let mut terminal = Terminal::run(over_ssh(), 60);
    terminal.wait_for("Ctrl+C", 1);
    let state = terminal.link_value("state");
    terminal.paste(&redirect(
        &state,
        "error=access_denied&error_description=sentinel-d",
    ));
    assert!(!terminal.child.wait().unwrap().success());
    terminal.wait_for("declined at Cloudflare", 1);
    assert!(terminal.is_restored() && !terminal.text().contains("sentinel"));
    let mut terminal = Terminal::run(over_ssh(), 60);
    terminal.wait_for("Ctrl+C", 1);
    terminal.type_in("\x03");
    assert!(!terminal.child.wait().unwrap().success());
    assert!(terminal.is_restored());
    assert!(!fob.secret("cloudflare/cf/oauth").exists());

    let mut terminal = Terminal::run(over_ssh(), 60);
    terminal.wait_for("Ctrl+C", 1);
    let state = terminal.link_value("state");
    terminal.paste(&redirect("another", "code=sentinel-a"));
    terminal.wait_for("belongs to another sign-in", 1);
    assert_eq!(exchanges().await, 0);
    let scopes = "a.read+".repeat(300);
    terminal.paste(&redirect(
        &state,
        &format!("code=sentinel-b&scope={scopes}"),
    ));
    assert!(
        terminal.child.wait().unwrap().success(),
        "{}",
        terminal.text()
    );
    assert_eq!(exchanges().await, 1);
    assert!(terminal.is_restored());
    let shown = terminal.text();
    assert!(!shown.contains("sentinel"), "the pasted code is shown");
    assert!(fob.secret("cloudflare/cf/oauth").exists());
    let (stdout, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&stdout), ["cf/acme/dev"]);
    let mut dirs = vec![fob.root.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let file = entry.unwrap().path();
            if file.is_dir() {
                dirs.push(file);
            } else {
                let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
                assert!(!text.contains("sentinel"), "{}", file.display());
            }
        }
    }
}

/// A new sign-in from another device that is declined, cancelled or
/// refused at the exchange leaves the earlier sign-in as it was.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_cross_device_sign_in_keeps_the_earlier_one() {
    let server = MockServer::start().await;
    // The code is refused; the earlier sign-in's renewal is not asked for.
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "The code is not valid.",
        })))
        .expect(1)
        .with_priority(1)
        .mount(&server)
        .await;
    mount_cloudflare(&server).await;
    let fob = Fob::new("cf-paste-keeps")
        .with_var("OMNIFOB_CLOUDFLARE_API", &server.uri())
        .with_var("OMNIFOB_CLOUDFLARE_DASH", &server.uri());
    fob.write_config(
        "[integrations.cf]\ntype = \"cloudflare\"\nclient_id = \"client-1\"\n\
         [integrations.cf.templates.dev]\npermissions = [\"Workers Scripts Write\"]\n",
    );
    fob.put_secret(
        "cloudflare/cf/oauth",
        &json!({
            "access_token": "oauth-access-1",
            "expires_at": "2100-01-01T00:00:00Z",
            "refresh_token": "oauth-refresh-1",
            "scopes": ["account-api-tokens.write", "workers-scripts.write"],
            "client_id": "client-1",
        }),
    );
    let earlier = std::fs::read(fob.secret("cloudflare/cf/oauth")).unwrap();
    let forced = || {
        let mut command = fob.command(&["login", "cf", "--force"]);
        command.env("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22");
        Terminal::run(command, 80)
    };
    let redirect =
        |state: &str, rest: &str| format!("http://localhost:8977/callback?state={state}&{rest}");

    let mut terminal = forced();
    terminal.wait_for("Ctrl+C", 1);
    let state = terminal.link_value("state");
    terminal.paste(&redirect(&state, "error=access_denied"));
    assert!(!terminal.child.wait().unwrap().success());
    terminal.wait_for("declined at Cloudflare", 1);
    assert_eq!(
        std::fs::read(fob.secret("cloudflare/cf/oauth")).unwrap(),
        earlier
    );

    let mut terminal = forced();
    terminal.wait_for("Ctrl+C", 1);
    terminal.type_in("\x03");
    assert!(!terminal.child.wait().unwrap().success());
    assert!(terminal.is_restored());
    assert_eq!(
        std::fs::read(fob.secret("cloudflare/cf/oauth")).unwrap(),
        earlier
    );

    let mut terminal = forced();
    terminal.wait_for("Ctrl+C", 1);
    let state = terminal.link_value("state");
    terminal.paste(&redirect(&state, "code=sentinel-c"));
    assert!(!terminal.child.wait().unwrap().success());
    assert!(terminal.is_restored());
    // The provider's own explanation is shown; the pasted code is not.
    terminal.wait_for("The code is not valid.", 1);
    assert!(
        !terminal.text().contains("sentinel"),
        "the pasted code is shown"
    );
    assert_eq!(
        std::fs::read(fob.secret("cloudflare/cf/oauth")).unwrap(),
        earlier
    );
    server.verify().await;
    // Still signed in with it.
    let printed = exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    assert_eq!(printed.len(), 1, "{printed:?}");
}
