//! The state directory, the vault, revocation and background renewal.

#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use jiff::{SignedDuration, Timestamp};
#[cfg(unix)]
use serde_json::Value;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
use crate::support::age;
use crate::support::{
    Fob, entries, error_line, exec_child, mount_portal, portal_config, synced_portal, texts,
};

#[test]
fn the_test_store_needs_an_absolute_directory_and_says_it_is_unsafe() {
    let fob = Fob::new("store");
    fob.write_config(&portal_config("acme"));
    let (stdout, stderr) = fob.ok(&["status"]);
    assert!(stderr.contains("UNENCRYPTED"), "{stderr}");
    assert!(stdout.contains("unencrypted files in"), "{stdout}");
    for value in ["test-plaintext-files", "test-plaintext-files:relative"] {
        let output = fob
            .command(&["status"])
            .env("OMNIFOB_KEYRING", value)
            .output()
            .unwrap();
        let (_, stderr) = texts(&output);
        assert!(!output.status.success(), "{value}");
        assert!(stderr.contains("directory"), "{stderr}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn state_is_private_and_locks_are_named_by_the_whole_profile_id() {
    let (fob, _server) = synced_portal("state").await;
    fob.ok(&["creds", "acme/prod/Admin"]);
    let state = fob.root.join("state").join("omnifob");
    assert!(
        entries(&state.join("locks"))
            .contains(&"credentials-acme%2Fprod%2F%41dmin.lock".to_string()),
        "{:?}",
        entries(&state.join("locks"))
    );
    assert!(
        !entries(&state).iter().any(|name| name.ends_with(".tmp")),
        "{:?}",
        entries(&state)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(&state.join("locks")), 0o700);
        assert_eq!(mode(&state.join("profiles.json")), 0o600);
    }
}

#[test]
fn the_encrypted_vault_keeps_secrets_sealed_with_a_passphrase() {
    let fob = Fob::new("vault");
    fob.write_config(
        "[integrations.t]\ntype = \"token\"\n[integrations.t.secrets]\nkey = [\"MY_KEY\"]\n",
    );
    let vault = fob.root.join("vault");
    let run = |args: &[&str], passphrase: Option<&str>, stdin: Option<&str>| {
        use std::io::Write;
        let mut cmd = fob.command(args);
        cmd.env(
            "OMNIFOB_KEYRING",
            format!("encrypted-file:{}", vault.display()),
        )
        .env("OMNIFOB_VAULT_KEY_CACHE", "0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
        if let Some(p) = passphrase {
            cmd.env("OMNIFOB_VAULT_PASSPHRASE", p);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.unwrap_or_default().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let pass = Some("a vault passphrase");
    let output = run(
        &["login", "t", "--token-stdin"],
        pass,
        Some("vault-secret-123"),
    );
    assert!(output.status.success(), "{:?}", texts(&output));
    let output = run(&["creds", "t/default/token"], pass, None);
    assert!(output.status.success(), "{:?}", texts(&output));
    assert!(texts(&output).0.contains("vault-secret-123"));
    let names = entries(&vault);
    assert!(names.contains(&"vault.json".to_string()), "{names:?}");
    assert!(
        names.contains(&"token%2Ft%2Fsecrets.sealed".to_string()),
        "{names:?}"
    );
    for name in &names {
        let bytes = std::fs::read(vault.join(name)).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("vault-secret"),
            "{name}"
        );
    }
    let status = texts(&run(&["status"], pass, None)).0;
    assert!(
        status.contains("files encrypted with a passphrase in"),
        "{status}"
    );
    // The command gets the secret, never the vault's passphrase.
    let keyring = format!("encrypted-file:{}", vault.display());
    let seen = exec_child(
        &fob,
        "t/default/token",
        &[
            ("OMNIFOB_KEYRING", &keyring),
            ("OMNIFOB_VAULT_KEY_CACHE", "0"),
            ("OMNIFOB_VAULT_PASSPHRASE", "a vault passphrase"),
        ],
        &["MY_KEY", "OMNIFOB_VAULT_PASSPHRASE"],
    );
    assert_eq!(
        seen,
        ["MY_KEY=vault-secret-123", "OMNIFOB_VAULT_PASSPHRASE unset"]
    );

    let stderr = texts(&run(
        &["creds", "t/default/token"],
        Some("another passphrase"),
        None,
    ))
    .1;
    assert!(stderr.contains("wrong passphrase"), "{stderr}");
    // Without a terminal or a passphrase, the vault stays locked.
    let output = run(&["creds", "t/default/token"], None, None);
    assert!(!output.status.success());
    assert!(
        texts(&output).1.contains("is locked"),
        "{:?}",
        texts(&output)
    );
    // Which scripts and agents read as `vault_locked`, naming the vault.
    let output = fob
        .command(&["exec", "t/default/token", "--", "true"])
        .env("OMNIFOB_KEYRING", &keyring)
        .env("OMNIFOB_VAULT_KEY_CACHE", "0")
        .env("CLAUDECODE", "1")
        .output()
        .unwrap();
    let error = error_line(&output);
    assert_eq!(error["code"], "vault_locked", "{error}");
    assert_eq!(error["vault"], vault.display().to_string(), "{error}");
}

/// No program fob starts is given the vault's passphrase: git, the
/// clipboard tools, what finds the default browser and the system's opener
/// are stand-ins here that record whether they got it, and fail the first
/// time, so the ones fob falls back to run too.
#[cfg(unix)]
#[test]
fn programs_fob_starts_do_not_get_the_vault_passphrase() {
    use std::os::unix::fs::PermissionsExt;
    let fob = Fob::new("passphrase-env");
    fob.write_config(
        "[integrations.t]\ntype = \"token\"\nconsole = \"https://console.example.test/\"\n[integrations.t.secrets]\ntoken = [\"T_TOKEN\"]\n",
    );
    fob.ok(&["sync"]);
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = fob.root.join("log");
    let readers = ["pbpaste", "powershell.exe", "wl-paste", "xclip", "xsel"];
    let writers = ["pbcopy", "clip.exe", "wl-copy", "xclip", "xsel"];
    let openers = ["xdg-open", "wslview"];
    let others = [
        "git",
        "plutil",
        "reg.exe",
        "cmd.exe",
        "wslpath",
        "xdg-settings",
    ];
    for tool in readers
        .iter()
        .chain(&writers)
        .chain(&openers)
        .chain(&others)
    {
        let path = bin.join(tool);
        let exit = u8::from(!openers.contains(tool));
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\necho \"{tool} ${{OMNIFOB_VAULT_PASSPHRASE+given}}\" >> '{}'\nexit {exit}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |args: &[&str]| -> Vec<String> {
        let _ = std::fs::remove_file(&log);
        // Only the stand-ins: nothing real may open.
        fob.command(args)
            .env("PATH", &bin)
            .env_remove("BROWSER")
            .env("OMNIFOB_VAULT_PASSPHRASE", "a vault passphrase")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        // The opener is not waited for.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            let opened = text
                .lines()
                .any(|l| openers.iter().any(|o| l.starts_with(o)));
            let opens = args == ["console", "t"];
            if !opens || opened || std::time::Instant::now() > deadline {
                return text.lines().map(str::to_string).collect();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };
    let mut cases = vec![
        (vec!["add", "github"], vec!["git"]),
        (
            vec!["login", "t", "--from-clipboard"],
            if cfg!(target_os = "macos") {
                vec!["pbpaste"]
            } else {
                vec!["wl-paste", "xclip", "xsel"]
            },
        ),
        (
            vec!["console", "t", "--copy"],
            if cfg!(target_os = "macos") {
                vec!["pbcopy"]
            } else {
                vec!["wl-copy", "xclip", "xsel"]
            },
        ),
    ];
    // macOS's opener is found by its absolute path, so it has no stand-in.
    if cfg!(target_os = "linux") {
        cases.push((vec!["console", "t"], vec![]));
    }
    for (args, expected) in cases {
        let ran = run(&args);
        assert!(!ran.is_empty(), "fob {args:?} started nothing");
        for tool in expected {
            assert!(ran.contains(&format!("{tool} ")), "fob {args:?}: {ran:?}");
        }
        assert!(
            !ran.iter().any(|line| line.ends_with("given")),
            "fob {args:?}: {ran:?}"
        );
    }
}

/// The renewal fob starts in the background opens an encrypted vault whose
/// passphrase came from the environment, while the helper it runs does not
/// get the passphrase.
#[cfg(unix)]
#[test]
fn a_background_renewal_opens_the_vault_and_its_helper_does_not_get_the_passphrase() {
    use std::os::unix::fs::PermissionsExt;
    let fob = Fob::new("renew-vault");
    let log = fob.root.join("log");
    let helper = fob.root.join("helper");
    let expires = Timestamp::now() + SignedDuration::from_hours(1);
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho \"${{OMNIFOB_VAULT_PASSPHRASE+given}}\" >> '{}'\necho '{{\"env\":{{\"T\":\"x\"}},\"expires_at\":\"{expires}\"}}'\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\ncommand = ['{}']\n",
        helper.display()
    ));
    let runs = || std::fs::read_to_string(&log).unwrap_or_default();
    let exec = || {
        let output = fob
            .command(&["exec", "c/default/helper", "--", "/bin/sh", "-c", ":"])
            .env(
                "OMNIFOB_KEYRING",
                format!("encrypted-file:{}", fob.root.join("vault").display()),
            )
            .env("OMNIFOB_VAULT_KEY_CACHE", "0")
            .env("OMNIFOB_VAULT_PASSPHRASE", "a vault passphrase")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
    };
    let wait_for = |count: usize| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while runs().lines().count() < count && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(runs().lines().count() >= count, "{:?}", runs());
    };
    exec();
    exec();
    assert_eq!(runs().lines().count(), 1);
    let cx = omnifob_core::Context::builder()
        .state_dir(fob.root.join("state").join("omnifob"))
        .keychain(omnifob_core::store::Keychain::Named(format!(
            "encrypted-file:{}",
            fob.root.join("vault").display()
        )))
        .vault_passphrase(Some("a vault passphrase".into()))
        .build();
    {
        let _entered = cx.enter();
        let key = omnifob_core::store::credentials_key("c/default/helper");
        let mut entry: Value = omnifob_core::store::get(&key).unwrap().unwrap();
        age(&mut entry, 52, 8);
        omnifob_core::store::set(&key, &entry).unwrap();
    }
    exec();
    // The second fetch can only be a renewal's: the command had one cached.
    wait_for(2);
    assert!(!runs().contains("given"), "{:?}", runs());
}

/// `fob revoke --all` clears every cached credential; `fob logout --all`
/// signs out of every integration and goes on past those not signed in.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_and_logout_all() {
    let (fob, server) = synced_portal("all").await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    for profile in ["acme/dev/Admin", "acme/prod/Admin"] {
        fob.ok(&["creds", profile, "--format", "credential-process"]);
        assert!(fob.secret(&format!("credentials/{profile}")).exists());
    }
    let (_, stderr) = fob.ok(&["revoke", "--all"]);
    assert!(
        stderr.contains("deleted 0 token(s) and invalidated all cached credentials"),
        "{stderr}"
    );
    for profile in ["acme/dev/Admin", "acme/prod/Admin"] {
        assert!(!fob.secret(&format!("credentials/{profile}")).exists());
    }
    fob.fails(&["revoke", "--all", "acme/dev/Admin"]);
    // A corrupt profiles.json does not stop it: the Cloudflare tokens are
    // read from the catalog.
    let profiles = fob.root.join("state").join("omnifob").join("profiles.json");
    let saved = std::fs::read(&profiles).unwrap();
    std::fs::write(&profiles, "{ not json").unwrap();
    let (_, stderr) = fob.ok(&["revoke", "--all"]);
    assert!(
        stderr.contains("ignoring the discovered profiles"),
        "{stderr}"
    );
    std::fs::write(&profiles, saved).unwrap();

    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    fob.write_config(&config);
    let (_, stderr) = fob.ok(&["logout", "--all"]);
    assert!(stderr.contains("fob: signed out of 'acme'"), "{stderr}");
    assert!(
        stderr.contains("fob: already signed out of 'other'"),
        "{stderr}"
    );
    assert!(!fob.secret("aws-sso/acme/token").exists());
}

/// `fob revoke --all` holds for credentials `profiles.json` does not name
/// (lost, damaged, or another state directory's) and for those the keychain
/// will not delete, and fails when it cannot make sure of that.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_everything_needs_no_profiles() {
    let (fob, server) = synced_portal("revoke-unknown").await;
    let profiles = fob.root.join("state/omnifob/profiles.json");
    let healthy = std::fs::read(&profiles).unwrap();
    let entry = fob.secret("credentials/acme/dev/Admin");
    let fetches = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/federation/credentials")
            .count()
    };
    let mut asked = 0;
    let revoke_from = |state: &str| {
        fob.command(&["revoke", "--all"])
            .env("XDG_STATE_HOME", fob.root.join(state))
            .output()
            .unwrap()
    };
    for case in ["damaged", "missing", "unreadable", "elsewhere", "healthy"] {
        fob.ok(&["creds", "acme/dev/Admin"]);
        fob.ok(&["creds", "acme/dev/Admin"]);
        asked += 1;
        assert_eq!(fetches().await, asked, "{case}");
        let mut state = "state";
        match case {
            "damaged" => std::fs::write(&profiles, "{ not json").unwrap(),
            "missing" => std::fs::remove_file(&profiles).unwrap(),
            "unreadable" => {
                std::fs::remove_file(&profiles).unwrap();
                std::fs::create_dir(&profiles).unwrap();
            }
            "elsewhere" => state = "state-2",
            _ => {}
        }
        // Twice: the second finds nothing to do.
        for _ in 0..2 {
            let output = revoke_from(state);
            assert!(output.status.success(), "{case}: {:?}", texts(&output));
        }
        assert_eq!(entry.exists(), case != "healthy", "{case}");
        if case == "unreadable" {
            std::fs::remove_dir(&profiles).unwrap();
        }
        std::fs::write(&profiles, &healthy).unwrap();
    }
    fob.ok(&["creds", "acme/dev/Admin"]);
    fob.ok(&["creds", "acme/prod/Admin"]);
    asked += 2;

    // A directory in an entry's place cannot be deleted as a file.
    let dev = std::fs::read(&entry).unwrap();
    std::fs::remove_file(&entry).unwrap();
    std::fs::create_dir(&entry).unwrap();
    let (_, stderr) = fob.ok(&["revoke", "--all"]);
    assert!(
        stderr.contains("the keychain could not delete 1 cached credential")
            && stderr.contains("invalidated all cached credentials"),
        "{stderr}"
    );
    assert!(!fob.secret("credentials/acme/prod/Admin").exists());
    std::fs::remove_dir(&entry).unwrap();
    std::fs::write(&entry, dev).unwrap();
    fob.ok(&["creds", "acme/dev/Admin"]);
    asked += 1;
    assert_eq!(fetches().await, asked);

    let generation = fob.secret("generation");
    std::fs::remove_file(&generation).unwrap();
    std::fs::create_dir(&generation).unwrap();
    let stderr = fob.fails(&["revoke", "--all"]);
    assert!(
        stderr.contains("could not clear the cached credentials"),
        "{stderr}"
    );
    assert!(!stderr.contains("cleared every"), "{stderr}");
}

/// Two state directories sharing one keychain see each other's sign-ins,
/// sign-outs and refreshed credentials, since what they share is the
/// keychain, not the profiles or locks.
#[cfg(unix)]
#[test]
fn state_directories_sharing_a_keychain_see_each_others_changes() {
    use std::os::unix::fs::PermissionsExt;

    let fob = Fob::new("shared-keychain");
    let (runs, helper) = (fob.root.join("runs"), fob.root.join("helper"));
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho run >> '{}'\nn=$(wc -l < '{}' | tr -d ' ')\n\
             echo \"{{\\\"env\\\":{{\\\"VALUE\\\":\\\"run-$n\\\"}},\\\"expires_at\\\":\\\"2100-01-01T00:00:00Z\\\"}}\"\n",
            runs.display(),
            runs.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    fob.write_config(&format!(
        "[integrations.t]\ntype = \"token\"\n[integrations.t.secrets]\ntoken = [\"TOKEN\"]\n\n\
         [integrations.c]\ntype = \"command\"\ncommand = ['{}']\n",
        helper.display()
    ));
    let other = fob.root.join("state-2");
    // `fob <args>` in the first or the second state directory.
    let run = |second: bool, args: &[&str], stdin: Option<&str>| {
        let mut command = fob.command(args);
        if second {
            command.env("XDG_STATE_HOME", &other);
        }
        if let Some(stdin) = stdin {
            let file = fob.root.join("stdin");
            std::fs::write(&file, stdin).unwrap();
            command.stdin(std::fs::File::open(&file).unwrap());
        }
        let output = command.output().unwrap();
        let (stdout, stderr) = texts(&output);
        (
            output.status.success(),
            stdout.to_string(),
            stderr.to_string(),
        )
    };
    let value = |second: bool, profile: &str, var: &str| {
        let shown = format!("printf %s \"${var}\"");
        let (ok, stdout, stderr) = run(
            second,
            &["exec", profile, "--", "/bin/sh", "-c", &shown],
            None,
        );
        assert!(ok, "{stderr}");
        stdout
    };
    let runs_so_far = || {
        std::fs::read_to_string(&runs)
            .unwrap_or_default()
            .lines()
            .count()
    };
    assert!(run(false, &["login", "t", "--token-stdin"], Some("one\n")).0);
    for second in [false, true] {
        let (ok, _, stderr) = run(second, &["sync"], None);
        assert!(ok, "{stderr}");
    }
    let (_, list, _) = run(false, &["list", "--json"], None);
    let list: Value = serde_json::from_str(&list).unwrap();
    let id = |name: &str| {
        list["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["id"].as_str())
            .find(|id| id.starts_with(&format!("{name}/")))
            .unwrap()
            .to_string()
    };
    let (token, command) = (id("t"), id("c"));

    // A sign-in replaced in one is the one the other uses.
    assert_eq!(value(true, &token, "TOKEN"), "one");
    assert!(run(false, &["login", "t", "--token-stdin"], Some("two\n")).0);
    assert_eq!(value(true, &token, "TOKEN"), "two");

    // Credentials cached by one are used by the other; a refresh forced in
    // one replaces them for both.
    assert_eq!(value(false, &command, "VALUE"), "run-1");
    assert_eq!(value(true, &command, "VALUE"), "run-1");
    let (ok, _, stderr) = run(
        true,
        &[
            "exec",
            &command,
            "--no-cache",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ],
        None,
    );
    assert!(ok, "{stderr}");
    assert_eq!(runs_so_far(), 2);
    assert_eq!(value(false, &command, "VALUE"), "run-2");
    assert_eq!(runs_so_far(), 2);

    // Signed out in one is signed out in the other.
    assert!(run(true, &["logout", "t"], None).0);
    let (ok, _, stderr) = run(
        false,
        &["exec", &token, "--", "/bin/sh", "-c", "true"],
        None,
    );
    assert!(!ok);
    assert!(stderr.contains("fob login t"), "{stderr}");
}

/// A command that was getting credentials when everything was revoked may
/// use them, but they are not handed out again.
#[cfg(unix)]
#[test]
fn credentials_fetched_across_a_revoke_are_not_reused() {
    let fob = Fob::new("revoke-late");
    let (runs, go) = (fob.root.join("runs"), fob.root.join("go"));
    let helper = fob.root.join("helper");
    std::fs::write(
        &helper,
        format!(
            "echo run >> '{}'\nwhile [ ! -e '{}' ]; do sleep 0.05; done\necho '{{\"env\":{{\"T\":\"x\"}},\"expires_at\":\"2100-01-01T00:00:00Z\"}}'\n",
            runs.display(),
            go.display()
        ),
    )
    .unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\nname = \"h\"\ncommand = ['/bin/sh', '{}']\n",
        helper.display()
    ));
    fob.ok(&["sync"]);
    let count = || std::fs::read_to_string(&runs).map_or(0, |s| s.lines().count());
    let slow = fob
        .command(&["creds", "c/default/h"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while count() == 0 {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    fob.ok(&["revoke", "--all"]);
    std::fs::write(&go, "").unwrap();
    assert!(slow.wait_with_output().unwrap().status.success());
    fob.ok(&["creds", "c/default/h"]);
    assert_eq!(count(), 2);
    fob.ok(&["creds", "c/default/h"]);
    assert_eq!(count(), 2);
    // One profile's revoke waits for such a command instead.
    std::fs::remove_file(&go).unwrap();
    let slow = fob
        .command(&["creds", "c/default/h", "--no-cache"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    while count() == 2 {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut revoke = fob.command(&["revoke", "c/default/h"]).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(revoke.try_wait().unwrap().is_none());
    std::fs::write(&go, "").unwrap();
    assert!(slow.wait_with_output().unwrap().status.success());
    assert!(revoke.wait().unwrap().success());
    fob.ok(&["creds", "c/default/h"]);
    assert_eq!(count(), 4);
}

/// The same across two state directories sharing a keychain: a command in
/// one that was fetching when everything was revoked from the other caches
/// its result late, and neither directory hands it out again.
#[cfg(unix)]
#[test]
fn a_late_result_across_state_directories_is_not_reused() {
    let fob = Fob::new("revoke-late-roots");
    let (runs, go) = (fob.root.join("runs"), fob.root.join("go"));
    let helper = fob.root.join("helper");
    // The first run waits for `go`; each result names its run.
    std::fs::write(
        &helper,
        format!(
            r#"echo run >> '{runs}'
n=$(($(wc -l < '{runs}')))
if [ "$n" -eq 1 ]; then while [ ! -e '{go}' ]; do sleep 0.05; done; fi
echo "{{\"env\":{{\"T\":\"run-$n\"}},\"expires_at\":\"2100-01-01T00:00:00Z\"}}"
"#,
            runs = runs.display(),
            go = go.display()
        ),
    )
    .unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\nname = \"h\"\ncommand = ['/bin/sh', '{}']\n",
        helper.display()
    ));
    let in_root = |state: &str, args: &[&str]| {
        let mut command = fob.command(args);
        command.env("XDG_STATE_HOME", fob.root.join(state));
        command
    };
    let handed = |state: &str| {
        let output = in_root(state, &["creds", "c/default/h"]).output().unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
        let stdout = texts(&output).0;
        let run = stdout.split("run-").nth(1).expect("a run");
        run.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    };
    let count = || std::fs::read_to_string(&runs).map_or(0, |s| s.lines().count());
    for state in ["state", "state-2"] {
        assert!(in_root(state, &["sync"]).status().unwrap().success());
    }

    let slow = in_root("state", &["creds", "c/default/h"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while count() == 0 {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        in_root("state-2", &["revoke", "--all"])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(handed("state-2"), "2");
    std::fs::write(&go, "").unwrap();
    let late = slow.wait_with_output().unwrap();
    assert!(late.status.success());
    assert!(texts(&late).0.contains("run-1"), "{:?}", texts(&late));
    // The late result took the new one's place under the same key, so the
    // next command fetches once more; neither hands out run 1.
    let next = handed("state");
    assert_ne!(next, "1");
    assert_eq!(handed("state-2"), next);
    assert_eq!(handed("state"), next);
    assert_eq!(count(), 3);
}

/// Only credentials reused near their end start a renewal in the background:
/// new ones, however short, do not, nor do those asked for without the cache.
#[cfg(unix)]
#[test]
fn only_a_reused_credential_near_its_end_is_renewed_in_the_background() {
    use std::os::unix::fs::PermissionsExt;
    let fob = Fob::new("renew-when");
    let (log, lasts) = (fob.root.join("log"), fob.root.join("lasts"));
    let helper = fob.root.join("helper");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho run >> '{}'\necho \"{{\\\"env\\\":{{\\\"T\\\":\\\"x\\\"}},\\\"expires_at\\\":\\\"$(cat '{}')\\\"}}\"\n",
            log.display(),
            lasts.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\ncommand = ['{}']\nttl = \"1h\"\n",
        helper.display()
    ));
    let lasting = |mins: i64| {
        let expires = Timestamp::now() + SignedDuration::from_mins(mins);
        std::fs::write(&lasts, expires.to_string()).unwrap();
    };
    let runs = || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .count()
    };
    // How many renewals a command started, and how often the helper ran.
    let creds = |args: &[&str]| {
        let before = runs();
        let output = fob
            .command(&[&["creds", "c/default/helper"], args].concat())
            .env("OMNIFOB_LOG", "debug")
            .output()
            .unwrap();
        let (_, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        let renewals = stderr.matches("in the background").count();
        (renewals, runs() - before)
    };
    for mins in [1, 3, 5] {
        lasting(mins);
        assert_eq!([creds(&[]), creds(&[])], [(0, 1), (0, 1)], "{mins}");
    }
    for mins in [6, 15, 60] {
        fob.ok(&["revoke", "--all"]);
        lasting(mins);
        assert_eq!([creds(&[]), creds(&[])], [(0, 1), (0, 0)], "{mins}");
    }
    // Near the end: the cached ones are handed out and renewed once.
    fob.age_credentials("c/default/helper", 52, 8);
    let before = runs();
    assert_eq!(creds(&[]).0, 1);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let cached = || std::fs::read_to_string(fob.secret("credentials/c/default/helper")).unwrap();
    let aged = cached();
    while (runs() == before || cached() == aged) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(creds(&[]), (0, 0));
    assert_eq!(runs(), before + 1);
    // Asked for anew, they start none either.
    fob.age_credentials("c/default/helper", 52, 8);
    assert_eq!(creds(&["--ttl", "30m"]), (0, 1));
    assert_eq!(creds(&["--no-cache"]), (0, 1));
}

/// `fob renew`, which fob starts in the background: one renewal of a
/// profile at a time, the others returning at once.
#[tokio::test(flavor = "multi_thread")]
async fn renewals_of_one_profile_do_not_overlap() {
    let server = MockServer::start().await;
    let fob = Fob::new("renew").with_server(&server);
    fob.write_config(&portal_config("acme"));
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "roleCredentials": {
                        "accessKeyId": "ASIARENEWED",
                        "secretAccessKey": "role-secret",
                        "sessionToken": "role-session",
                        "expiration": 4_102_444_800_000i64,
                    }
                }))
                .set_delay(std::time::Duration::from_secs(2)),
        )
        .mount(&server)
        .await;
    fob.ok(&["sync"]);
    // Nothing is cached, so nothing is renewed.
    fob.ok(&["renew", "acme/dev/Admin"]);
    let fetched = async || {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|r| r.url.path() == "/federation/credentials")
            .count()
    };
    assert_eq!(fetched().await, 0);
    fob.ok(&["creds", "acme/dev/Admin"]);
    fob.ok(&["renew", "acme/dev/Admin"]);
    assert_eq!(fetched().await, 1, "not due yet");
    fob.age_credentials("acme/dev/Admin", 52, 8);
    let renewals: Vec<_> = (0..3)
        .map(|_| {
            fob.command(&["renew", "acme/dev/Admin"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for renewal in renewals {
        let output = renewal.wait_with_output().unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
    }
    assert_eq!(fetched().await, 2);
    // One that waited for another finds nothing left to do.
    fob.ok(&["renew", "acme/dev/Admin"]);
    let (stdout, _) = fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    assert!(stdout.contains("ASIARENEWED"), "{stdout}");
    assert_eq!(fetched().await, 2);
    // Nor is anything renewed once all of it was revoked.
    fob.age_credentials("acme/dev/Admin", 52, 8);
    let aged = std::fs::read_to_string(fob.secret("credentials/acme/dev/Admin")).unwrap();
    fob.ok(&["revoke", "--all"]);
    std::fs::write(fob.secret("credentials/acme/dev/Admin"), aged).unwrap();
    fob.ok(&["renew", "acme/dev/Admin"]);
    assert_eq!(fetched().await, 2);
    // A profile that is gone is nothing to renew.
    fob.ok(&["renew", "acme/gone/Admin"]);
}
