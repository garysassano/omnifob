//! GitHub accounts: sign-in, `git` credentials and the `gh` shim.

#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
use crate::support::FOB;
#[cfg(unix)]
use crate::support::newly_audited;
use crate::support::{Fob, texts};

#[test]
fn signing_is_interactive_and_respects_agent_access() {
    let fob = Fob::new("signing-refuse");
    fob.write_config("[agent]\nprofiles = [\"other/*/*\"]\n[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let setup = ["github", "signing", "setup", "gh"];
    for output in [fob.run_as_agent(&setup), fob.run(&setup)] {
        assert!(!output.status.success());
        assert!(texts(&output).1.contains("requires a human"));
    }
    let output = fob.run_as_agent(&["github", "signing", "check", "gh"]);
    assert!(!output.status.success());
    assert!(texts(&output).1.contains("not_open_to_agents"));
    let output = fob.run_as_agent(&["github", "signing", "check"]);
    assert!(!texts(&output).0.contains("octocat"));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn signing_setup_pins_the_agent_key_and_checks_repository_overrides() {
    use crate::support::Terminal;
    use std::os::unix::fs::PermissionsExt;
    let server = MockServer::start().await;
    let fob = Fob::new("signing").with_var("OMNIFOB_GITHUB_API", &server.uri());
    let opened = fob.root.join("opened");
    fob.write_config(&format!(
        r#"
[browsers.work]
type = "command"
command = ['{}', "browser_child_records_its_url", "--exact", "--ignored", "{{url}}"]

[integrations.gh]
type = "github"
username = "octocat"
browser = "work"
"#,
        std::env::current_exe().unwrap().display()
    ));
    let tree = fob.root.join("Git tree");
    let repo = tree.join("repo");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .unwrap()
            .success()
    );
    let path = fob.root.join("key");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-C", "fixture", "-N", "", "-f"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let public = path.with_extension("pub");
    let key = std::fs::read_to_string(&public).unwrap();
    Mock::given(method("GET"))
        .and(wiremock::matchers::path("/users/octocat/ssh_signing_keys"))
        .respond_with({
            let opened = opened.clone();
            move |_: &wiremock::Request| {
                let body = if opened.exists() {
                    json!([{"key":key}])
                } else {
                    json!([])
                };
                ResponseTemplate::new(200).set_body_json(body)
            }
        })
        .mount(&server)
        .await;
    let setup = fob.command(&[
        "github",
        "signing",
        "setup",
        "gh",
        "--dir",
        tree.to_str().unwrap(),
        "--public-key",
        public.to_str().unwrap(),
    ]);
    // macOS runner homes under TMPDIR can exceed the Unix socket path limit.
    // Keep only the socket in a short, private directory for this test.
    let sockets = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let mut isolated = Command::new("ssh-agent");
    isolated
        .arg("-a")
        .arg(sockets.path().join("agent"))
        .args(["sh", "-ec", r#"ssh-add -q "$1"; shift; exec "$@""#, "test"])
        .arg(&path)
        .arg(setup.get_program())
        .args(setup.get_args())
        .current_dir(&repo);
    for (name, value) in setup.get_envs() {
        if let Some(value) = value {
            isolated.env(name, value);
        } else {
            isolated.env_remove(name);
        }
    }
    isolated.env("OMNIFOB_E2E_BROWSER_OUT", &opened);
    let mut t = Terminal::run(isolated, 120);
    t.wait_for("Verified GitHub committer", 1);
    t.type_in("test@example.invalid\r");
    t.wait_for("Sign and verify", 1);
    t.type_in("y");
    t.wait_for("Copy the public key", 1);
    t.type_in("n");
    t.wait_for("Apply these Git settings", 1);
    assert_eq!(
        std::fs::read_to_string(opened).unwrap(),
        "https://github.com/settings/keys passphrase=false"
    );
    assert!(
        !fob.root
            .join("home/.config/git/omnifob-octocat.inc")
            .exists()
    );
    t.type_in("y");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    let check = || {
        fob.command(&["github", "signing", "check"])
            .current_dir(&repo)
            .env("OMNIFOB_AGENT", "1")
            .env_remove("SSH_AUTH_SOCK")
            .output()
            .unwrap()
    };
    let result = check();
    assert!(result.status.success(), "{:?}", texts(&result));
    assert!(texts(&result).0.contains("signing untested"));
    assert!(
        Command::new("git")
            .current_dir(&repo)
            .args(["config", "user.signingKey", "other"])
            .status()
            .unwrap()
            .success()
    );
    let result = check();
    assert!(!result.status.success());
    assert!(texts(&result).0.contains("user.signingKey differs"));
}

/// `fob status` names the account a GitHub token belongs to, as GitHub
/// spells it, and never the configured one when they differ: fob refuses
/// that token, so the integration is not signed in. An expired token says
/// it expired rather than that none is stored.
#[test]
fn status_names_the_github_account_of_the_token() {
    let fob = Fob::new("status-github-account");
    fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
    );
    let status = |token: Value| {
        fob.put_secret("github/gh/token", &token);
        let (stdout, _) = fob.ok(&["status", "--json"]);
        let value: Value = serde_json::from_str(&stdout).unwrap();
        value["integrations"][0].clone()
    };
    let row = status(json!({ "token": "dummy", "login": "OctoCat", "sign_in": "token" }));
    assert_eq!(row["signed_in"], json!(true), "{row}");
    assert_eq!(row["account"], json!("OctoCat"), "{row}");

    let row = status(json!({ "token": "dummy", "login": "someone-else", "sign_in": "token" }));
    assert_eq!(row["signed_in"], json!(false), "{row}");
    assert_eq!(row["account"], Value::Null, "{row}");
    assert_eq!(row["run"], json!("fob login gh"), "{row}");

    let row = status(json!({
        "token": "dummy",
        "login": "octocat",
        "sign_in": "token",
        "expires_at": "2020-01-01T00:00:00Z",
    }));
    assert_eq!(row["signed_in"], json!(false), "{row}");
    assert_eq!(row["reason"], json!("session_expired"), "{row}");
}

/// Two GitHub accounts: `fob login` takes each token from stdin and syncs
/// its profile, and `fob git-credential get` answers git for the account
/// git names, passes other hosts on, and refuses an agent the account the
/// config keeps from agents.
#[tokio::test(flavor = "multi_thread")]
async fn git_gets_each_github_accounts_token_from_fob() {
    let server = MockServer::start().await;
    for (token, login) in [("tok-me", "octocat"), ("tok-client", "jdoe-client")] {
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(wiremock::matchers::header(
                "Authorization",
                format!("Bearer {token}").as_str(),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-OAuth-Scopes", "repo, read:org")
                    .set_body_json(json!({ "login": login })),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "login": "acme" }])))
        .mount(&server)
        .await;
    let fob = Fob::new("github-git").with_var("OMNIFOB_GITHUB_API", &server.uri());
    fob.write_config(
        "[agent]\nprofiles = [\"me/*/*\"]\n\n\
         [integrations.me]\ntype = \"github\"\nusername = \"octocat\"\n\n\
         [integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\n",
    );
    for (name, token) in [("me", "tok-me"), ("client", "tok-client")] {
        let output = fob.run_with_stdin(&["login", name, "--token-stdin"], token);
        let (_, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("with scopes repo, read:org"), "{stderr}");
    }
    let (stdout, _) = fob.ok(&["list"]);
    assert!(stdout.contains("me/octocat/github"), "{stdout}");
    assert!(stdout.contains("client/jdoe-client/github"), "{stdout}");

    let ask = |request: &str| {
        let output = fob.run_with_stdin(&["git-credential", "get"], request);
        assert!(output.status.success(), "{}", texts(&output).1);
        texts(&output)
    };
    let (stdout, _) = ask("protocol=https\nhost=github.com\nusername=jdoe-client\n\n");
    assert_eq!(stdout, "username=jdoe-client\npassword=tok-client\n");
    let (stdout, _) = ask("protocol=https\nhost=gist.github.com\nusername=octocat\n\n");
    assert_eq!(stdout, "username=octocat\npassword=tok-me\n");
    // Another host, or an account fob does not hold: the next helper answers.
    let (stdout, _) = ask("protocol=https\nhost=gitlab.com\nusername=octocat\n\n");
    assert_eq!(stdout, "");
    let (stdout, _) = ask("protocol=https\nhost=github.com\nusername=stranger\n\n");
    assert_eq!(stdout, "");
    // Two accounts and no username: refused, with what to set.
    let (stdout, stderr) = ask("protocol=https\nhost=github.com\n\n");
    assert_eq!(stdout, "quit=1\n");
    assert!(
        stderr.contains("credential.https://github.com.username"),
        "{stderr}"
    );
    // store and erase change nothing.
    for operation in ["store", "erase"] {
        let output = fob.run_with_stdin(
            &["git-credential", operation],
            "protocol=https\nhost=github.com\nusername=octocat\npassword=x\n\n",
        );
        assert!(output.status.success());
        assert_eq!(texts(&output).0, "");
    }
    let (stdout, _) = ask("protocol=https\nhost=github.com\nusername=octocat\n\n");
    assert_eq!(stdout, "username=octocat\npassword=tok-me\n");

    // Under an agent, only the accounts [agent] profiles allows.
    let as_agent = |request: &str| {
        use std::io::Write;
        let mut child = fob
            .command(&["git-credential", "get"])
            .env("CLAUDECODE", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let (stdout, stderr) = texts(&output);
        (stdout.to_string(), stderr.to_string())
    };
    let (stdout, _) = as_agent("protocol=https\nhost=github.com\nusername=octocat\n\n");
    assert_eq!(stdout, "username=octocat\npassword=tok-me\n");
    let (stdout, stderr) = as_agent("protocol=https\nhost=github.com\nusername=jdoe-client\n\n");
    assert_eq!(stdout, "quit=1\n");
    assert!(
        stderr.contains("client/jdoe-client/github is not open to agents"),
        "{stderr}"
    );
    // A previous sign-in can still have more scopes than the config asks for.
    for grant in [
        "admin:ssh_signing_key",
        "write:ssh_signing_key",
        "write:gpg_key",
        "admin:public_key",
    ] {
        fob.put_secret(
            "github/me/token",
            &json!({
                "token":"dummy", "login":"octocat", "sign_in":"token", "scopes":["repo",grant]
            }),
        );
        let (stdout, stderr) = as_agent("protocol=https\nhost=github.com\nusername=octocat\n\n");
        assert_eq!(stdout, "quit=1\n");
        assert!(
            stderr.contains("key management is not open to agents"),
            "{stderr}"
        );
        let result = fob.run_as_agent(&["exec", "me/octocat/github", "--", "never-run"]);
        assert!(
            texts(&result).1.contains("not_open_to_agents"),
            "{:?}",
            texts(&result)
        );
        assert!(
            ask("protocol=https\nhost=github.com\nusername=octocat\n\n")
                .0
                .contains("password=")
        );
    }
}

/// `fob gh` runs gh as the account for the repository the command acts on:
/// the owner it names, else the current repository's account by git's
/// username. A fake gh on PATH reports the token it got. `fob shim gh`
/// writes a `gh` that does the same and is never taken for the real one.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gh_runs_as_the_account_for_the_repository_it_acts_on() {
    use std::os::unix::fs::PermissionsExt;

    let server = MockServer::start().await;
    for (token, login, orgs) in [
        ("tok-me", "octocat", json!([])),
        ("tok-client", "jdoe-client", json!([{ "login": "acme" }])),
    ] {
        let auth = format!("Bearer {token}");
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(wiremock::matchers::header("Authorization", auth.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-OAuth-Scopes", "repo, read:ssh_signing_key")
                    .set_body_json(json!({ "login": login })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/orgs"))
            .and(wiremock::matchers::header("Authorization", auth.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(orgs))
            .mount(&server)
            .await;
    }
    let fob = Fob::new("github-gh").with_var("OMNIFOB_GITHUB_API", &server.uri());
    fob.write_config(
        "[integrations.me]\ntype = \"github\"\nusername = \"octocat\"\n\n[integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\n",
    );
    for (name, token) in [("me", "tok-me"), ("client", "tok-client")] {
        let output = fob.run_with_stdin(&["login", name, "--token-stdin"], token);
        assert!(output.status.success(), "{}", texts(&output).1);
    }

    // A fake gh, and a git repository whose account git names as octocat.
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let fake = bin.join("gh");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho \"token=$GH_TOKEN github_token=${GITHUB_TOKEN:-} args=$*\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let repo = fob.root.join("repo");
    std::fs::create_dir_all(fob.home()).unwrap();
    std::fs::write(
        fob.home().join(".gitconfig"),
        "[credential \"https://github.com\"]\n\tusername = octocat\n",
    )
    .unwrap();
    let init = Command::new("git")
        .args(["init", "-q"])
        .arg(&repo)
        .env("HOME", fob.home())
        .status()
        .unwrap();
    assert!(init.success());
    let fob_dir = Path::new(FOB).parent().unwrap().to_path_buf();
    let path = |first: &Path| {
        std::env::join_paths(
            [first.to_path_buf(), bin.clone(), fob_dir.clone()]
                .into_iter()
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap()
    };
    let gh = |dir: &Path, args: &[&str]| {
        let output = fob
            .command(&[&["gh"], args].concat())
            .current_dir(dir)
            .env("PATH", path(&bin))
            .env("GITHUB_TOKEN", "ambient")
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        (
            output.status.success(),
            stdout.to_string(),
            stderr.to_string(),
        )
    };

    // The owner the command names picks the account, wherever it runs.
    let (ok, stdout, stderr) = gh(&repo, &["pr", "list", "-R", "acme/web"]);
    assert!(ok, "{stderr}");
    assert_eq!(
        stdout,
        "token=tok-client github_token= args=pr list -R acme/web\n"
    );
    let (_, stdout, _) = gh(&fob.root, &["api", "repos/acme/web/pulls"]);
    assert!(stdout.starts_with("token=tok-client "), "{stdout}");
    for routed in [
        &["api", "users/jdoe-client/repos"][..],
        &["repo", "list", "acme"][..],
        &["repo", "create", "acme/new-app", "--private"][..],
        &["search", "repos", "--owner", "acme"][..],
        &["secret", "list", "--org=acme"][..],
        &[
            "event",
            "listen",
            "--resource=https://github.com/acme/web/pull/1",
        ][..],
    ] {
        let (ok, stdout, stderr) = gh(&repo, routed);
        assert!(ok, "{routed:?}: {stderr}");
        assert!(
            stdout.starts_with("token=tok-client "),
            "{routed:?}: {stdout}"
        );
    }
    // Otherwise the repository's account, as git names it.
    let (ok, stdout, stderr) = gh(&repo, &["pr", "list"]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("token=tok-me "), "{stdout}");
    assert!(
        stderr.contains("ignoring GH_TOKEN/GITHUB_TOKEN"),
        "{stderr}"
    );
    // Outside a repository, git's global username still names the account,
    // as it does for git.
    let (ok, stdout, stderr) = gh(&fob.root, &["api", "user"]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("token=tok-me "), "{stdout}");
    // Without one, two accounts and nothing named: refused.
    std::fs::write(fob.home().join(".gitconfig"), "").unwrap();
    let (ok, _, stderr) = gh(&fob.root, &["api", "user"]);
    assert!(!ok);
    assert!(stderr.contains("outside a repository"), "{stderr}");
    std::fs::write(
        fob.home().join(".gitconfig"),
        "[credential \"https://github.com\"]\n\tusername = octocat\n",
    )
    .unwrap();
    // An account git names that fob does not hold is refused, naming both fixes.
    std::fs::write(
        fob.home().join(".gitconfig"),
        "[credential \"https://github.com\"]\n\tusername = mona-client\n",
    )
    .unwrap();
    let (ok, _, stderr) = gh(&repo, &["pr", "list"]);
    assert!(!ok);
    assert!(
        stderr.contains("fob add github <name> --username mona-client")
            && stderr.contains("without the shim"),
        "{stderr}"
    );
    std::fs::write(
        fob.home().join(".gitconfig"),
        "[credential \"https://github.com\"]\n\tusername = octocat\n",
    )
    .unwrap();

    // gh auth only for status and help.
    let (ok, stdout, stderr) = gh(&repo, &["auth", "login"]);
    assert!(!ok && stdout.is_empty());
    assert!(stderr.contains("only `gh auth status`"), "{stderr}");

    // The shim runs `fob gh`, and fob never takes it for the real gh.
    let shims = fob.root.join("shims");
    fob.ok(&["shim", "gh", "--dir", shims.to_str().unwrap()]);
    fob.ok(&["shim", "gh", "--dir", shims.to_str().unwrap()]);
    let output = Command::new(shims.join("gh"))
        .args(["pr", "view", "https://github.com/acme/web/pull/1"])
        .current_dir(&repo)
        .envs(
            fob.command(&[])
                .get_envs()
                .filter_map(|(k, v)| Some((k, v?))),
        )
        .env("PATH", path(&shims))
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.starts_with("token=tok-client "), "{stdout}");
    // A gh that is not fob's shim is kept unless --force.
    let stderr = fob.fails(&["shim", "gh", "--dir", bin.to_str().unwrap()]);
    assert!(stderr.contains("is not fob's shim"), "{stderr}");

    // OMNIFOB_VAULT_PASSPHRASE and GIT_CONFIG_* never reach gh,
    // and `[audit] enabled = true` logs both `gh` and `git-credential`.
    let env_gh = bin.join("gh");
    std::fs::write(
        &env_gh,
        "#!/bin/sh\necho \"pass=${OMNIFOB_VAULT_PASSPHRASE:-} cfg=${GIT_CONFIG_COUNT:-}\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&env_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    fob.write_config(
        "[audit]\nenabled = true\n\n[agent]\nprofiles = [\"me/*/*\"]\n\n[integrations.me]\ntype = \"github\"\nusername = \"octocat\"\n\n[integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\n",
    );
    let output = fob
        .command(&["gh", "pr", "list"])
        .current_dir(&repo)
        .env("PATH", path(&bin))
        .env("OMNIFOB_VAULT_PASSPHRASE", "top-secret-vault-pass")
        .env("GIT_CONFIG_COUNT", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "pass= cfg=\n");

    // `fob git-credential` refuses an account outside fob under a restricted
    // agent, instead of passing through to another credential helper.
    let output = fob
        .command(&["git-credential", "get"])
        .env("CLAUDECODE", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut child = output;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"protocol=https\nhost=github.com\nusername=mona-client\n\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(stdout.trim(), "quit=1");
        assert!(stderr.contains("mona-client"), "{stderr}");
        assert!(stderr.contains("[agent]"), "{stderr}");
    }

    // `fob git-credential` records an audit entry too.
    let output = fob.run_with_stdin(
        &["git-credential", "get"],
        "protocol=https\nhost=github.com\nusername=octocat\n\n",
    );
    assert!(output.status.success(), "{}", texts(&output).1);
    let audit = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"command\":\"gh\"") && audit.contains("\"profile\":\"me/octocat/github\""),
        "{audit}"
    );
    assert!(
        audit.contains("\"command\":\"git-credential\"")
            && audit.contains("\"via\":\"git-credential\""),
        "{audit}"
    );
}

/// A GitHub integration with an OAuth app signs in with the device flow,
/// in two steps for an agent.
#[tokio::test(flavor = "multi_thread")]
async fn github_signs_in_with_the_device_flow_in_two_steps() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-1", "user_code": "WXYZ-9876",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900, "interval": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "gho-9" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "login": "octocat" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let fob = Fob::new("github-device")
        .with_var("OMNIFOB_GITHUB_API", &server.uri())
        .with_var("OMNIFOB_GITHUB_WEB", &server.uri());
    fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"app-1\"\n",
    );

    let output = fob.run_as_agent(&["login", "gh", "--start", "--no-browser"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("https://github.com/login/device"),
        "{stderr}"
    );
    assert!(stderr.contains("code: WXYZ-9876"), "{stderr}");
    let output = fob.run_as_agent(&["login", "gh", "--wait"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("the token acts as octocat"), "{stderr}");
    let (stdout, _) = fob.ok(&["list"]);
    assert!(stdout.contains("gh/octocat/github"), "{stdout}");
}

#[test]
fn a_github_account_signs_in_through_github_clis_oauth_app_by_default() {
    let fob = Fob::new("github-oauth-default");
    let print = |extra: &[&str]| {
        let mut args = vec!["add", "github", "--username", "octocat", "--print"];
        args.extend_from_slice(extra);
        fob.ok(&args).0
    };
    assert_eq!(
        print(&[]),
        "[integrations.github]\ntype = \"github\"\nusername = \"octocat\"\n"
    );
    assert!(
        print(&["--client-id", "Ov23li"])
            .ends_with("oauth_app = \"own\"\nclient_id = \"Ov23li\"\n")
    );
    assert!(
        print(&["--oauth-app", "git-credential-manager"])
            .ends_with("oauth_app = \"git-credential-manager\"\n")
    );
    assert!(print(&["--oauth-app", "own"]).ends_with("oauth_app = \"own\"\n"));
    // GitHub CLI's app is the default; `client_id` always writes `oauth_app = "own"`.
    assert!(!print(&["--oauth-app", "github-cli"]).contains("oauth_app"));
    let own = print(&["--oauth-app", "own", "--client-id", "Ov23li"]);
    assert!(
        own.ends_with("oauth_app = \"own\"\nclient_id = \"Ov23li\"\n"),
        "{own}"
    );
    assert!(print(&["--sign-in", "token"]).ends_with("sign_in = \"token\"\n"));
    let stderr = fob.fails(&[
        "add",
        "github",
        "--username",
        "octocat",
        "--sign-in",
        "token",
        "--client-id",
        "Ov23li",
    ]);
    assert!(
        stderr.contains("--client-id and --oauth-app apply to --sign-in oauth"),
        "{stderr}"
    );
    let stderr = fob.fails(&[
        "add",
        "github",
        "--username",
        "octocat",
        "--oauth-app",
        "github-cli",
        "--client-id",
        "Ov23li",
    ]);
    assert!(
        stderr.contains("--client-id applies to --oauth-app own"),
        "{stderr}"
    );

    // An own app without a client ID, a sign-in that no one can answer,
    // says how to register the app.
    fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\n",
    );
    for args in [&["login", "gh"][..], &["login", "gh", "--start"]] {
        let stderr = texts(&fob.run_as_agent(args)).1;
        assert!(
            stderr.contains("has no client_id yet")
                && stderr.contains("https://github.com/settings/applications/new"),
            "{args:?}: {stderr}"
        );
    }
    // A token sign-in is a classic token by default, and starts no device
    // flow.
    fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
    );
    let stderr = texts(&fob.run_as_agent(&["login", "gh", "--start"])).1;
    assert!(stderr.contains("signs in with a pasted token"), "{stderr}");
    // A key of another sign-in fails to load, saying what to add.
    fob.write_config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\ntoken = \"classic\"\n",
    );
    let stderr = fob.fails(&["list"]);
    assert!(stderr.contains("add sign_in = \"token\""), "{stderr}");
}

#[test]
fn shim_works_with_invalid_config() {
    let fob = Fob::new("gh-shim-invalid-config");
    fob.write_config("this is not valid toml = [");
    let shims = fob.root.join("shims");
    fob.ok(&["shim", "gh", "--dir", shims.to_str().unwrap()]);
    assert!(shims.join("gh").is_file());
    assert_eq!(shims.join("gh.cmd").is_file(), cfg!(windows));
}

/// Git Bash runs `gh`, everything else on Windows `gh.cmd`. A file fob did
/// not write under either name refuses both, so no half of a shim is left.
#[cfg(windows)]
#[test]
fn windows_shim_covers_git_bash_and_refuses_as_a_whole() {
    let fob = Fob::new("gh-shim-windows");
    let read = |file: &std::path::Path| std::fs::read_to_string(file).unwrap();
    for (kept, other) in [("gh", "gh.cmd"), ("gh.cmd", "gh")] {
        let shims = fob.root.join(format!("shims-{kept}"));
        let args = ["shim", "gh", "--dir", shims.to_str().unwrap()];
        std::fs::create_dir_all(&shims).unwrap();
        std::fs::write(shims.join(kept), "mine").unwrap();
        let stderr = fob.fails(&args);
        assert!(stderr.contains("is not fob's shim"), "{stderr}");
        assert_eq!(read(&shims.join(kept)), "mine");
        assert!(!shims.join(other).exists());

        fob.ok(&[&args[..], &["--force"]].concat());
        // Its own files are replaced without --force.
        fob.ok(&args);
        let script = read(&shims.join("gh"));
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(script.ends_with("exec fob gh \"$@\"\n"), "{script}");
        assert!(!script.contains('\r'), "{script}");
        assert!(read(&shims.join("gh.cmd")).ends_with("@fob gh %*\r\n"));
    }
}

#[cfg(unix)]
#[test]
fn gh_passes_through_local_and_enterprise_commands_and_handles_bare_repos() {
    use std::os::unix::fs::PermissionsExt;

    let fob = Fob::new("gh-passthrough-bare");
    fob.write_config(
        "[integrations.me]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
    );
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let fake = bin.join("gh");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho \"token=${GH_TOKEN:-} ent=${GH_ENTERPRISE_TOKEN:-} args=$*\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        [bin.clone()]
            .into_iter()
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();

    // Local command (`gh --version`) runs even with no signed-in accounts and
    // outside a repository, and scrubs ambient GH_TOKEN.
    let output = fob
        .command(&["gh", "--version"])
        .current_dir(&fob.root)
        .env("PATH", &path)
        .env("GH_TOKEN", "ambient")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "token= ent= args=--version\n");

    // GitHub Enterprise (`GH_HOST` or `-R ghe...`) passes through with
    // `GH_ENTERPRISE_TOKEN` preserved and no `github.com` token injected.
    let output = fob
        .command(&["gh", "pr", "list"])
        .current_dir(&fob.root)
        .env("PATH", &path)
        .env("GH_HOST", "ghe.example.com")
        .env("GH_ENTERPRISE_TOKEN", "ghe-tok")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "token= ent=ghe-tok args=pr list\n");

    // Bare repository counts as inside a repository (reports no signed-in
    // account rather than "outside a repository").
    let bare = fob.root.join("bare.git");
    let init = Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(&bare)
        .env("HOME", fob.home())
        .status()
        .unwrap();
    assert!(init.success());
    let output = fob
        .command(&["gh", "pr", "list"])
        .current_dir(&bare)
        .env("PATH", &path)
        .output()
        .unwrap();
    let (_, stderr) = texts(&output);
    assert!(!output.status.success());
    assert!(
        stderr.contains("no GitHub account is signed in"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn one_unreadable_github_sign_in_does_not_block_other_accounts() {
    use std::os::unix::fs::PermissionsExt;

    let server = MockServer::start().await;
    for (token, login, orgs) in [
        ("tok-me", "octocat", json!([])),
        ("tok-work", "jdoe-work", json!([{ "login": "work-org" }])),
    ] {
        let auth = format!("Bearer {token}");
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(wiremock::matchers::header("Authorization", auth.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "login": login })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/user/orgs"))
            .and(wiremock::matchers::header("Authorization", auth.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(orgs))
            .mount(&server)
            .await;
    }
    let fob = Fob::new("github-unreadable").with_var("OMNIFOB_GITHUB_API", &server.uri());
    fob.write_config(
        "[integrations.me]\ntype = \"github\"\nusername = \"octocat\"\n\n[integrations.work]\ntype = \"github\"\nusername = \"jdoe-work\"\n",
    );
    for (name, token) in [("me", "tok-me"), ("work", "tok-work")] {
        let output = fob.run_with_stdin(&["login", name, "--token-stdin"], token);
        assert!(output.status.success(), "{}", texts(&output).1);
    }

    // Replace `work`'s stored token file with a directory so reading it raises
    // an I/O error on every platform, simulating a locked/unreadable entry.
    let work_secret = fob.secret("github/work/token");
    std::fs::remove_file(&work_secret).unwrap();
    std::fs::create_dir_all(&work_secret).unwrap();

    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let fake = bin.join("gh");
    std::fs::write(&fake, "#!/bin/sh\necho \"token=$GH_TOKEN args=$*\"\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    // `fob gh` targeting the healthy account warns about `work` and succeeds.
    let output = fob
        .command(&["gh", "pr", "list", "-R", "octocat/demo"])
        .current_dir(&fob.root)
        .env("PATH", &path)
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "token=tok-me args=pr list -R octocat/demo\n");
    assert!(stderr.contains("fob: warning: skipping 'work'"), "{stderr}");

    // `fob gh` targeting the unreadable account's org fails with cause and fix.
    let output = fob
        .command(&["gh", "pr", "list", "-R", "work-org/app"])
        .current_dir(&fob.root)
        .env("PATH", &path)
        .output()
        .unwrap();
    let (_, stderr) = texts(&output);
    assert!(!output.status.success());
    assert!(stderr.contains("work"), "{stderr}");
    assert!(stderr.contains("fob login work"), "{stderr}");
    assert!(
        !stderr.contains("fob: warning: skipping 'work'"),
        "{stderr}"
    );

    // `fob git-credential get` without a username warns about `work` and
    // answers with the remaining healthy account.
    let output = fob.run_with_stdin(
        &["git-credential", "get"],
        "protocol=https\nhost=github.com\n\n",
    );
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("username=octocat\n"), "{stdout}");
    assert!(stdout.contains("password=tok-me\n"), "{stdout}");
    assert!(stderr.contains("fob: warning: skipping 'work'"), "{stderr}");

    // `fob git-credential get` naming the unreadable account fails closed
    // with `quit=1`, naming the cause and fix.
    let output = fob.run_with_stdin(
        &["git-credential", "get"],
        "protocol=https\nhost=github.com\nusername=jdoe-work\n\n",
    );
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "quit=1\n");
    assert!(stderr.contains("work"), "{stderr}");
    assert!(stderr.contains("fob login work"), "{stderr}");
}

/// gh and git get the same account for the same identity, however it is
/// named. A refusal comes before gh runs or any token is handed out, so
/// the audit log has nothing of it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gh_and_git_answer_as_the_same_account() {
    use std::os::unix::fs::PermissionsExt;

    let server = MockServer::start().await;
    for (token, login, orgs) in [
        ("tok-me", "octocat", json!([])),
        ("tok-client", "jdoe-client", json!([{ "login": "acme" }])),
    ] {
        let auth = format!("Bearer {token}");
        for (at, body) in [("/user", json!({ "login": login })), ("/user/orgs", orgs)] {
            Mock::given(method("GET"))
                .and(path(at))
                .and(wiremock::matchers::header("Authorization", auth.as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
    }
    let fob = Fob::new("github-same-account").with_var("OMNIFOB_GITHUB_API", &server.uri());
    let integration = |name: &str, login: &str| {
        format!("[integrations.{name}]\ntype = \"github\"\nusername = \"{login}\"\n\n")
    };
    fob.write_config(&format!(
        "[audit]\nenabled = true\n\n{}{}{}",
        integration("me", "octocat"),
        integration("client", "jdoe-client"),
        integration("old", "past-user"),
    ));
    for (name, token) in [("me", "tok-me"), ("client", "tok-client")] {
        let output = fob.run_with_stdin(&["login", name, "--token-stdin"], token);
        assert!(output.status.success(), "{}", texts(&output).1);
    }

    // A fake gh that says which token it has, and one alias behind another.
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let fake = bin.join("gh");
    let aliases = "repo tok: hush\nhush: auth token\nmine: pr list -R $1\n";
    std::fs::write(
        &fake,
        format!("#!/bin/sh\nif [ \"$1 $2\" = 'alias list' ]; then printf '{}'; exit; fi\necho \"$GH_TOKEN\"\n", aliases.replace('\n', "\\n")),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let gh_config = fob.root.join("gh-config");
    std::fs::create_dir_all(&gh_config).unwrap();
    std::fs::write(
        gh_config.join("config.yml"),
        format!("aliases:\n    {}", aliases.replace('\n', "\n    ")),
    )
    .unwrap();
    let path_var = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    let profile = |account: &str| match account {
        "me" => "me/octocat/github",
        "client" => "client/jdoe-client/github",
        "old" => "old/past-user/github",
        _ => "",
    };
    let mut seen = 0;
    newly_audited(&fob, &mut seen);
    let mut check = |entry: &str,
                     active: &str,
                     var: (&str, &str),
                     words: &str,
                     expected: Result<&str, &str>| {
        let mut command = match entry {
            "gh" => fob.command(&[&["gh"][..], &words.split(' ').collect::<Vec<_>>()].concat()),
            _ => fob.command(&["git-credential", "get"]),
        };
        command
            .current_dir(&fob.root)
            .env("PATH", &path_var)
            .env("GH_CONFIG_DIR", &gh_config);
        if !active.is_empty() {
            command.env("OMNIFOB_PROFILE", profile(active));
        }
        if !var.0.is_empty() {
            command.env(var.0, var.1);
        }
        let request = fob.root.join("request");
        std::fs::write(&request, words.replace(' ', "\n") + "\n\n").unwrap();
        let output = command
            .stdin(std::fs::File::open(&request).unwrap())
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        let case =
            format!("{entry} {words} as {active:?} {var:?}\nstdout: {stdout}\nstderr: {stderr}");
        let audited = newly_audited(&fob, &mut seen);
        match expected {
            Ok("nobody") => assert!(
                output.status.success() && stdout.is_empty() && audited.is_empty(),
                "{case}"
            ),
            Ok(account) => {
                let token = match entry {
                    "gh" => format!("tok-{account}\n"),
                    _ => format!("password=tok-{account}\n"),
                };
                assert!(output.status.success() && stdout.contains(&token), "{case}");
                // gh is started with the token; git is handed it.
                let event = if entry == "gh" {
                    "launch gh"
                } else {
                    "handed git-credential"
                };
                assert_eq!(audited, [format!("{event} {}", profile(account))], "{case}");
            }
            Err(says) => {
                let silent = if entry == "gh" { "" } else { "quit=1\n" };
                assert_eq!(stdout, silent, "{case}");
                assert_eq!(output.status.success(), entry != "gh", "{case}");
                assert!(stderr.contains(says), "{case}");
                assert!(audited.is_empty(), "{audited:?}\n{case}");
            }
        }
    };
    let none = ("", "");
    let git = "protocol=https host=github.com";

    // The account's own login.
    check("gh", "", none, "pr list -R jdoe-client/app", Ok("client"));
    check(
        "git",
        "",
        none,
        &format!("{git} username=jdoe-client"),
        Ok("client"),
    );
    // The profile `fob exec` or `fob use` named, when nothing else is.
    check("gh", "client", none, "pr list", Ok("client"));
    check("git", "client", none, git, Ok("client"));
    // git's own username for the directory or URL comes before it.
    check(
        "git",
        "client",
        none,
        &format!("{git} username=octocat"),
        Ok("me"),
    );
    // An account that is signed out is never replaced by another.
    check(
        "gh",
        "",
        none,
        "pr list -R past-user/app",
        Err("fob login old"),
    );
    check(
        "git",
        "",
        none,
        &format!("{git} username=past-user"),
        Err("fob login old"),
    );
    check("gh", "old", none, "pr list", Err("fob login old"));
    check("git", "old", none, git, Err("fob login old"));
    // Two accounts, and nothing says which.
    check("gh", "", none, "pr list", Err("outside a repository"));
    check("git", "", none, git, Err("several GitHub accounts"));
    // A profile of another provider names no GitHub account.
    let aws = ("OMNIFOB_PROFILE", "acme/dev/Admin");
    check("gh", "", aws, "pr list", Err("outside a repository"));
    check("git", "", aws, git, Err("several GitHub accounts"));
    // Hosts that are not GitHub's go on to git's next helper.
    check(
        "git",
        "client",
        none,
        "protocol=https host=gitlab.com",
        Ok("nobody"),
    );
    check(
        "git",
        "client",
        none,
        "protocol=https host=ghe.example.com username=jdoe-client",
        Ok("nobody"),
    );
    // What gh is told to act on comes before GH_REPO.
    let gh_repo = ("GH_REPO", "octocat/app");
    check("gh", "", gh_repo, "pr list", Ok("me"));
    check("gh", "", gh_repo, "repo view acme/web", Ok("client"));
    // Aliases, one behind another and under a command, are followed.
    check("gh", "", none, "mine acme/web", Ok("client"));
    check(
        "gh",
        "client",
        none,
        "repo tok",
        Err("only `gh auth status`"),
    );

    // Neither needs a sync to know an account by its login.
    std::fs::remove_file(fob.root.join("state/omnifob/profiles.json")).unwrap();
    check("gh", "", none, "pr list -R jdoe-client/app", Ok("client"));
    check(
        "git",
        "",
        none,
        &format!("{git} username=jdoe-client"),
        Ok("client"),
    );
}

/// Enabling `expiring_tokens = true` keeps credential reads working with an
/// older non-expiring OAuth sign-in, starts a new `offline_access` login on
/// the next ordinary `fob login`, preserves the older session on refusal or
/// missing expiry/refresh metadata, and keeps the new session once stored.
#[tokio::test(flavor = "multi_thread")]
async fn expiring_tokens_switches_on_next_ordinary_login() {
    use wiremock::matchers::body_string_contains;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let mount_user = |token: &'static str| {
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(wiremock::matchers::header(
                "authorization",
                format!("Bearer {token}"),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-oauth-scopes", "gist, read:org, repo, workflow")
                    .set_body_json(json!({ "login": "octocat" })),
            )
    };
    mount_user("gho_plain").mount(&server).await;
    mount_user("gho_no_expiry").mount(&server).await;
    mount_user("ghu_expiring").mount(&server).await;

    let fob = Fob::new("github-expiring-ordinary")
        .with_var("OMNIFOB_GITHUB_API", &server.uri())
        .with_var("OMNIFOB_GITHUB_WEB", &server.uri());
    let base_config = "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n";
    fob.write_config(base_config);

    // 1. Initial sign-in without expiring_tokens stores a non-expiring token.
    let s1 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-1",
            "user_code": "ONE-1111",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p1 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_plain",
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let (_, stderr) = fob.ok(&["login", "gh", "--no-browser"]);
    assert!(stderr.contains("the token acts as octocat"), "{stderr}");
    drop((s1, p1));

    // 2. Opt into expiring_tokens: credential reads keep working with the old token.
    fob.write_config(&format!("{base_config}expiring_tokens = true\n"));
    let (stdout, _) = fob.ok(&["check", "--integration", "gh", "--json"]);
    let rows: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rows["results"][0]["ok"], true, "{rows}");
    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    let creds: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(creds["env"]["GH_TOKEN"], "gho_plain");

    // 3. Refusal on ordinary login preserves the working non-expiring session.
    let s2 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-denied",
            "user_code": "TWO-2222",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p2 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-denied"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "error": "access_denied"
        })))
        .mount_as_scoped(&server)
        .await;
    let stderr = fob.fails(&["login", "gh", "--no-browser"]);
    assert!(stderr.contains("cancelled on GitHub"), "{stderr}");
    drop((s2, p2));
    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["env"]["GH_TOKEN"],
        "gho_plain"
    );

    // 4. Reply missing expiry/refresh fails clearly without overwriting the older token.
    let s3 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-no-exp",
            "user_code": "THR-3333",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p3 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-no-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_no_expiry",
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let stderr = fob.fails(&["login", "gh", "--no-browser"]);
    assert!(
        stderr.contains("without an expiry or a refresh token"),
        "{stderr}"
    );
    drop((s3, p3));
    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["env"]["GH_TOKEN"],
        "gho_plain"
    );

    // 5. Successful ordinary login requests offline_access, stores the expiring
    //    renewable session, and a subsequent login keeps it without starting again.
    let s4 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-exp",
            "user_code": "FOU-4444",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p4 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ghu_expiring",
            "expires_in": 28800,
            "refresh_token": "ghr_expiring",
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let (_, stderr) = fob.ok(&["login", "gh", "--no-browser"]);
    assert!(stderr.contains("the token acts as octocat"), "{stderr}");
    drop((s4, p4));

    let starts_before: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/login/device/code")
        .collect();
    assert_eq!(starts_before.len(), 4);
    assert!(!String::from_utf8_lossy(&starts_before[0].body).contains("offline_access"));
    assert!(String::from_utf8_lossy(&starts_before[3].body).contains("offline_access"));

    let (stdout, _) = fob.ok(&["status", "--json"]);
    let status: Value = serde_json::from_str(&stdout).unwrap();
    let row = &status["integrations"][0];
    assert_eq!(row["signed_in"], true, "{row}");
    assert_eq!(row["account"], "octocat", "{row}");
    assert_eq!(row["renews"], true, "{row}");
    assert!(row["expires_at"].is_string(), "{row}");

    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    let creds: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(creds["env"]["GH_TOKEN"], "ghu_expiring");
    assert!(creds["expires_at"].is_string(), "{creds}");

    // Subsequent ordinary login keeps the new expiring, renewable session.
    let (_, stderr) = fob.ok(&["login", "gh", "--no-browser"]);
    assert!(stderr.contains("kept the sign-in of 'gh'"), "{stderr}");
    let starts_after = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/login/device/code")
        .count();
    assert_eq!(starts_after, 4);
}

/// Enabling `expiring_tokens = true` also declines reuse on `login --start`
/// and `--wait`, preserves the older session when `--wait` fails or receives
/// missing metadata, and keeps the new session on the next `--start`.
#[tokio::test(flavor = "multi_thread")]
async fn expiring_tokens_switches_on_next_two_step_login() {
    use wiremock::matchers::body_string_contains;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    for token in ["gho_plain", "ghu_no_refresh", "ghu_expiring"] {
        Mock::given(method("GET"))
            .and(path("/user"))
            .and(wiremock::matchers::header(
                "authorization",
                format!("Bearer {token}"),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-oauth-scopes", "gist, read:org, repo, workflow")
                    .set_body_json(json!({ "login": "octocat" })),
            )
            .mount(&server)
            .await;
    }

    let fob = Fob::new("github-expiring-two-step")
        .with_var("OMNIFOB_GITHUB_API", &server.uri())
        .with_var("OMNIFOB_GITHUB_WEB", &server.uri());
    let base_config = "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n";
    fob.write_config(base_config);

    // 1. Obtain a non-expiring token via --start / --wait.
    let s1 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-1",
            "user_code": "ONE-1111",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p1 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_plain",
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let out = fob.run_as_agent(&["login", "gh", "--start", "--no-browser", "--json"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    assert_eq!(
        serde_json::from_str::<Value>(&texts(&out).0).unwrap()["status"],
        "started"
    );
    let out = fob.run_as_agent(&["login", "gh", "--wait"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    drop((s1, p1));

    // 2. Turn on expiring_tokens: --start must start a new flow with offline_access.
    fob.write_config(&format!("{base_config}expiring_tokens = true\n"));
    let s2 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-missing-refresh",
            "user_code": "TWO-2222",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p2 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-missing-refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ghu_no_refresh",
            "expires_in": 28800,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let out = fob.run_as_agent(&["login", "gh", "--start", "--no-browser", "--json"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    assert_eq!(
        serde_json::from_str::<Value>(&texts(&out).0).unwrap()["status"],
        "started"
    );
    let out = fob.run_as_agent(&["login", "gh", "--wait"]);
    assert!(!out.status.success());
    let (_, stderr) = texts(&out);
    assert!(stderr.contains("without a refresh token"), "{stderr}");
    drop((s2, p2));
    // Older working session survives the failed --wait.
    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["env"]["GH_TOKEN"],
        "gho_plain"
    );

    // 3. Refusal on --wait also preserves the older working session.
    let s3 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-refused",
            "user_code": "THR-3333",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p3 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-refused"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "error": "access_denied"
        })))
        .mount_as_scoped(&server)
        .await;
    let out = fob.run_as_agent(&["login", "gh", "--start", "--no-browser", "--json"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    let out = fob.run_as_agent(&["login", "gh", "--wait"]);
    assert!(!out.status.success());
    drop((s3, p3));
    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["env"]["GH_TOKEN"],
        "gho_plain"
    );

    // 4. Successful --start / --wait replaces the token, and the next --start keeps it.
    let s4 = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-exp",
            "user_code": "FOU-4444",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let p4 = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "ghu_expiring",
            "expires_in": 28800,
            "refresh_token": "ghr_expiring",
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    let out = fob.run_as_agent(&["login", "gh", "--start", "--no-browser", "--json"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    assert_eq!(
        serde_json::from_str::<Value>(&texts(&out).0).unwrap()["status"],
        "started"
    );
    let out = fob.run_as_agent(&["login", "gh", "--wait"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    drop((s4, p4));

    let starts: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/login/device/code")
        .collect();
    assert_eq!(starts.len(), 4);
    assert!(!String::from_utf8_lossy(&starts[0].body).contains("offline_access"));
    assert!(String::from_utf8_lossy(&starts[1].body).contains("offline_access"));
    assert!(String::from_utf8_lossy(&starts[3].body).contains("offline_access"));

    let (stdout, _) = fob.ok(&["status", "--json"]);
    let status: Value = serde_json::from_str(&stdout).unwrap();
    let row = &status["integrations"][0];
    assert_eq!(row["signed_in"], true, "{row}");
    assert_eq!(row["account"], "octocat", "{row}");
    assert_eq!(row["renews"], true, "{row}");
    assert!(row["expires_at"].is_string(), "{row}");

    let (stdout, _) = fob.ok(&["creds", "gh/octocat/github"]);
    let creds: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(creds["env"]["GH_TOKEN"], "ghu_expiring");
    assert!(creds["expires_at"].is_string(), "{creds}");

    // Next --start keeps the new session without hitting /login/device/code.
    let out = fob.run_as_agent(&["login", "gh", "--start", "--no-browser", "--json"]);
    assert!(out.status.success(), "{}", texts(&out).1);
    assert_eq!(
        serde_json::from_str::<Value>(&texts(&out).0).unwrap()["status"],
        "kept"
    );
    let starts_after = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/login/device/code")
        .count();
    assert_eq!(starts_after, 4);
}

#[test]
fn an_agent_cannot_start_a_device_login_for_key_management() {
    let fob = Fob::new("github-key-grant").with_var("OMNIFOB_GITHUB_WEB", "http://127.0.0.1:1");
    fob.write_config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nextra_scopes = [\"write:ssh_signing_key\"]\n");
    let output = fob.run_as_agent(&["login", "gh", "--start", "--no-browser"]);
    assert!(!output.status.success());
    assert!(
        texts(&output)
            .1
            .contains("key management is not open to agents")
    );
}
