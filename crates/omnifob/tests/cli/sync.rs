//! Syncing profiles from what is signed in, and what a sync keeps or drops.

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::cloudflare::{CF_ACCOUNT, cloudflare_fob, mount_cloudflare};
use crate::support::{Fob, lines, mount_portal, portal_config, synced_portal, texts};

#[tokio::test(flavor = "multi_thread")]
async fn sync_and_list() {
    let (fob, _server) = synced_portal("list").await;
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);
    let (stdout, _) = fob.ok(&["ls", "prod"]);
    assert_eq!(lines(&stdout), ["acme/prod/Admin"]);
    // Several words, as every other profile command takes them.
    let (stdout, _) = fob.ok(&["list", "prod", "admin"]);
    assert_eq!(lines(&stdout), ["acme/prod/Admin"]);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let profiles = &body["profiles"];
    assert_eq!(profiles[0]["id"], "acme/dev/Admin");
    assert_eq!(profiles.as_array().unwrap().len(), 2);
    assert!(body["warnings"].is_array(), "{body}");
    let stderr = fob.fails(&["creds", "nothing-matches"]);
    assert!(
        stderr.contains("no profile matches 'nothing-matches'"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn one_account_is_listed_by_access_with_the_role_each_chained_one_comes_from() {
    let server = MockServer::start().await;
    let fob = Fob::new("account").with_server(&server);
    fob.write_config(&format!(
        "{}[integrations.acme.chained.root]\nvia_role = \"Admin\"\nrole_name = \"root\"\n\
         [integrations.acme.chained.ro]\nvia_role = \"Admin\"\nrole_name = \"ReadOnly\"\n\
         [integrations.acme.chained.bg]\nvia_role = \"Admin\"\nrole_name = \"breakglass\"\n",
        portal_config("acme")
    ));
    fob.sign_in("acme");
    mount_portal(
        &server,
        &[("111111111111", "Dev"), ("222222222222", "Prod")],
    )
    .await;
    fob.ok(&["sync"]);

    let rows = |args: &[&str]| -> Vec<(String, Value, Value)> {
        let (stdout, _) = fob.ok(args);
        let body: Value = serde_json::from_str(&stdout).unwrap();
        body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["id"].as_str().unwrap().to_string(),
                    r["access"].clone(),
                    r["via"].clone(),
                )
            })
            .collect()
    };
    // Least access first; a role without a label may be anything, so last.
    let prod = vec![
        (
            "acme/prod/ReadOnly".to_string(),
            json!("read"),
            json!("acme/prod/Admin"),
        ),
        ("acme/prod/Admin".to_string(), json!("admin"), Value::Null),
        (
            "acme/prod/root".to_string(),
            json!("admin"),
            json!("acme/prod/Admin"),
        ),
        (
            "acme/prod/breakglass".to_string(),
            Value::Null,
            json!("acme/prod/Admin"),
        ),
    ];
    // By a profile in the account, or by the account ID.
    assert_eq!(
        rows(&["list", "--json", "--account", "acme/prod/Admin"]),
        prod
    );
    assert_eq!(rows(&["list", "--json", "--account", "222222222222"]), prod);
    // The rule covers every account with the permission set.
    assert_eq!(
        rows(&["list", "--json", "--account", "dev root"])[2].2,
        json!("acme/dev/Admin")
    );

    let stderr = fob.fails(&["list", "--account", "nothing"]);
    assert!(
        stderr.contains("no profile or account matches 'nothing'"),
        "{stderr}"
    );
    let stderr = fob.fails(&["list", "--account", "acme"]);
    assert!(stderr.contains("'acme' matches 8 profiles"), "{stderr}");
}

/// `fob sync --json` prints the same object whether all, some or none of the
/// integrations synced, and says whether it found or failed to save them.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn sync_reports_every_integration_as_json() {
    use std::os::unix::fs::PermissionsExt;
    let server = MockServer::start().await;
    let fob = Fob::new("sync-json").with_server(&server);
    let portals = |names: &[&str]| {
        let config: Vec<String> = names.iter().map(|name| portal_config(name)).collect();
        fob.write_config(&config.concat());
    };
    portals(&["acme", "other", "zeta"]);
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    let sync = |args: &[&str]| {
        let output = fob.run_as_agent(&[&["sync", "--json"], args].concat());
        let (stdout, stderr) = texts(&output);
        let body: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
        let last = stderr.lines().last().unwrap_or_default();
        let error = last.strip_prefix("fob-error: ");
        let error = error.map_or(Value::Null, |e| serde_json::from_str(e).unwrap());
        (output.status.code(), body, error)
    };
    let synced = json!([{ "name": "acme", "profiles": 1 }]);

    // All of them, twice: nothing changed is not nothing done.
    for _ in 0..2 {
        let (code, body, error) = sync(&["acme"]);
        assert_eq!((code, error), (Some(0), Value::Null));
        assert_eq!(
            (&body["integrations"], &body["failures"]),
            (&synced, &json!([]))
        );
    }

    // One named twice is one.
    let (_, body, _) = sync(&["acme", "acme"]);
    assert_eq!(body["integrations"], synced, "{body}");

    // Some of them, and only sign-ins are missing.
    let (code, body, error) = sync(&[]);
    assert_eq!(code, Some(3), "{error}");
    assert_eq!(body["integrations"], synced);
    for (row, name) in [(0, "other"), (1, "zeta")] {
        let row = &body["failures"][row];
        assert_eq!(row["integration"], name, "{body}");
        assert_eq!(row["code"], "login_required", "{body}");
        assert_eq!(row["run"], format!("fob login {name}"), "{body}");
        assert_eq!(row["stage"], "discover", "{body}");
    }
    assert_eq!(error["code"], "login_required", "{error}");
    assert_eq!(error["failures"], body["failures"]);

    // None of them, for one and for mixed reasons.
    let (code, body, error) = sync(&["other"]);
    assert_eq!((code, &error["integration"]), (Some(3), &json!("other")));
    assert_eq!(body["integrations"], json!([]));
    assert_eq!(body["failures"].as_array().unwrap().len(), 1, "{body}");
    let broken = fob.secret("aws-sso/zeta/token");
    std::fs::create_dir_all(&broken).unwrap();
    let (code, _, error) = sync(&["other", "zeta"]);
    assert_eq!(
        (code, &error["code"]),
        (Some(1), &json!("other")),
        "{error}"
    );
    assert_eq!(error["failures"][0]["code"], "login_required", "{error}");
    std::fs::remove_dir(&broken).unwrap();

    // Found, and not saved.
    let state = fob.root.join("state").join("omnifob");
    let allow = |mode| {
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let before = std::fs::read_to_string(state.join("profiles.json")).unwrap();
    allow(0o500);
    let (code, body, error) = sync(&["acme"]);
    allow(0o700);
    assert_eq!(code, Some(1), "{error}");
    assert_eq!(body["integrations"], json!([]), "{body}");
    assert_eq!(body["failures"][0]["stage"], "save", "{body}");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.starts_with("saving the synced profiles: "),
        "{error}"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("profiles.json")).unwrap(),
        before
    );

    assert_eq!(body["unsaved"]["code"], "other", "{body}");
    // Also when there was only something to drop.
    portals(&[]);
    allow(0o500);
    let (code, body, _) = sync(&[]);
    allow(0o700);
    assert_eq!((code, &body["failures"]), (Some(1), &json!([])), "{body}");
    assert_eq!(body["dropped"], json!([]), "{body}");
    assert!(body["unsaved"]["message"].is_string(), "{body}");

    // Dropped from the config, and no config at all.
    portals(&["other"]);
    let (_, body, _) = sync(&[]);
    assert_eq!(body["dropped"], json!(["acme"]), "{body}");
    std::fs::remove_file(fob.config_file()).unwrap();
    let (code, body, error) = sync(&[]);
    assert_eq!((code, body), (Some(1), Value::Null), "{error}");
}

/// `fob sync` keeps what synced when another integration fails, reports
/// every failure at the end, and `fob check` reports in config order.
#[tokio::test(flavor = "multi_thread")]
async fn sync_saves_what_synced_and_reports_the_rest() {
    let server = MockServer::start().await;
    let fob = Fob::new("sync-partial").with_server(&server);
    let mut config = String::new();
    for name in ["acme", "other", "zeta"] {
        config.push_str(
            &portal_config(name).replace("acme.awsapps.com", &format!("{name}.awsapps.com")),
        );
    }
    fob.write_config(&config);
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    let stderr = fob.fails(&["sync"]);
    assert!(stderr.contains("fob: acme: 1 profile"), "{stderr}");
    for name in ["other", "zeta"] {
        assert!(stderr.contains(&format!("syncing '{name}'")), "{stderr}");
    }
    assert!(
        stderr.contains("2 of 3 integrations did not sync"),
        "{stderr}"
    );
    let profiles =
        std::fs::read_to_string(fob.root.join("state").join("omnifob").join("profiles.json"))
            .unwrap();
    assert!(profiles.contains("acme/dev/Admin"), "{profiles}");

    // One failure is the error itself.
    let stderr = fob.fails(&["sync", "acme", "other"]);
    assert!(stderr.contains("fob: syncing 'other': "), "{stderr}");

    let output = fob.run(&["check"]);
    let (stdout, _) = texts(&output);
    assert!(!output.status.success());
    let checked: Vec<&str> = stdout
        .lines()
        .map(|l| l.split(':').next().unwrap_or_default())
        .collect();
    assert_eq!(
        checked,
        ["ok   acme", "FAIL other", "FAIL zeta"],
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_forgets_the_credentials_of_profiles_that_went_away() {
    let (fob, server) = synced_portal("prune").await;
    fob.ok(&["creds", "acme/dev/Admin"]);
    fob.ok(&["creds", "acme/prod/Admin"]);
    let dev = fob.secret("credentials/acme/dev/Admin");
    let prod = fob.secret("credentials/acme/prod/Admin");
    assert!(dev.exists() && prod.exists());

    // The Prod assignment is removed.
    server.reset().await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    let (_, stderr) = fob.ok(&["sync"]);
    assert!(stderr.contains("acme: 1 profile"), "{stderr}");
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin"]);
    assert!(dev.exists());
    assert!(!prod.exists());
}

/// Syncs that overlap: each loads the profiles before the other writes them.
#[tokio::test(flavor = "multi_thread")]
async fn syncs_at_the_same_time_keep_each_others_profiles() {
    let server = MockServer::start().await;
    mount_cloudflare(&server).await;
    let fob = cloudflare_fob("sync-overlap", &server);
    let cloudflare = std::fs::read_to_string(fob.config_file()).unwrap();
    let mut config = cloudflare.clone();
    for i in 0..60 {
        config.push_str(&format!(
            "\n[integrations.t{i}]\ntype = \"token\"\npreset = \"hetzner\"\n"
        ));
    }
    fob.write_config(&config);
    fob.put_secret("cloudflare/cf/bootstrap", &json!("boot-secret"));
    // The next answer about accounts names `account` and takes a while.
    let slow_accounts = async |account: &str| {
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(1500))
                    .set_body_json(json!({
                        "success": true,
                        "errors": [],
                        "result": [{ "id": CF_ACCOUNT, "name": account }],
                        "result_info": { "page": 1, "total_pages": 1 },
                    })),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
    };
    let accounts_asked = async || {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|r| r.url.path() == "/accounts")
            .count()
    };
    let start_slow_sync = async |names: &[&str]| {
        let before = accounts_asked().await;
        let mut child = fob
            .command(&[&["sync"], names].concat())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        while accounts_asked().await == before {
            if child.try_wait().unwrap().is_some() {
                panic!("{:?}", texts(&child.wait_with_output().unwrap()));
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        child
    };

    let tokens = |listed: &str| listed.matches("/default/hetzner").count();

    // Different integrations: both loaded none, and all are kept.
    slow_accounts("Acme").await;
    let names: Vec<String> = (0..60).map(|i| format!("t{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let slow = start_slow_sync(&[&["cf"], &names[..30]].concat()).await;
    fob.ok(&[&["sync"], &names[30..]].concat());
    assert!(slow.wait_with_output().unwrap().status.success());
    let (listed, _) = fob.ok(&["list"]);
    assert_eq!(tokens(&listed), 60, "{listed}");

    assert!(listed.contains("cf/acme/dev"), "{listed}");

    // The same one: what the sync that began first found is out of date, so
    // it looks again.
    slow_accounts("Before").await;
    let slow = start_slow_sync(&["cf"]).await;
    fob.ok(&["sync", "cf"]);
    let asked = accounts_asked().await;
    assert!(slow.wait_with_output().unwrap().status.success());
    assert_eq!(accounts_asked().await, asked + 1);
    let (listed, _) = fob.ok(&["list", "cf", "dev"]);
    assert_eq!(lines(&listed), ["cf/acme/dev"]);

    // Renamed meanwhile: the old name does not come back.
    slow_accounts("Before").await;
    let slow = start_slow_sync(&["cf"]).await;
    fob.ok(&["rename", "cf", "cloud"]);
    let (_, stderr) = texts(&slow.wait_with_output().unwrap());
    assert!(stderr.contains("not signed in"), "{stderr}");
    let (listed, _) = fob.ok(&["list"]);
    assert_eq!(tokens(&listed), 60, "{listed}");
    assert!(
        listed.contains("cloud/acme/dev") && !listed.contains("cf/"),
        "{listed}"
    );
}

/// What was synced is read as the config has it now: edits apply at once
/// where they can, and what they removed is not offered, though the file
/// keeps it until a full sync.
#[tokio::test(flavor = "multi_thread")]
async fn profiles_follow_the_config_without_a_sync() {
    let server = MockServer::start().await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    let fob = Fob::new("active").with_server(&server);
    let token = "[integrations.tok]\ntype = \"token\"\npreset = \"hetzner\"\n";
    fob.write_config(&format!("{}{token}", portal_config("acme")));
    fob.sign_in("acme");
    fob.ok(&["sync"]);
    let listed = || fob.ok(&["list"]).0;
    let synced = || {
        let file = fob.root.join("state/omnifob/profiles.json");
        let file: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let synced = file["integrations"].as_object().unwrap();
        let mut ids = Vec::new();
        for integration in synced.values() {
            for profile in integration["profiles"].as_array().unwrap() {
                ids.push(profile["id"].as_str().unwrap().to_string());
            }
        }
        ids.sort();
        ids
    };
    assert_eq!(lines(&listed()), ["acme/dev/Admin", "tok/default/hetzner"]);
    let asked = server.received_requests().await.unwrap().len();

    // A role added and an integration removed.
    let edited = format!(
        "{}[integrations.acme.chained.ro]\nvia_role = \"Admin\"\nrole_name = \"ReadOnly\"\n",
        portal_config("acme")
    );
    fob.write_config(&edited);
    assert_eq!(lines(&listed()), ["acme/dev/Admin", "acme/dev/ReadOnly"]);
    for query in ["tok/default/hetzner", "hetzner"] {
        let stderr = fob.fails(&["exec", query, "--", "true"]);
        assert!(stderr.contains("no profile matches"), "{stderr}");
    }
    let (status, _) = fob.ok(&["status"]);
    assert!(!status.contains("tok"), "{status}");
    let (exported, _) = fob.ok(&["export", "aws-config"]);
    assert!(exported.contains("acme/dev/ReadOnly"), "{exported}");
    // Nor offered to shells, a directory, Cargo or a background renewal.
    let completed = fob
        .command(&["--", "fob", "exec", ""])
        .env("COMPLETE", "fish")
        .output()
        .unwrap();
    let completed = texts(&completed).0;
    assert!(completed.contains("acme/dev/ReadOnly\t"), "{completed}");
    assert!(!completed.contains("tok/"), "{completed}");
    let dir = fob.root.join("tok-project");
    std::fs::create_dir_all(&dir).unwrap();
    fob.write_config(&format!(
        "{edited}\n[directories]\n'{}' = \"tok/default/hetzner\"\n",
        dir.display()
    ));
    let output = fob
        .command(&["env", "--shell", "bash"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success() && stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("is not a profile"), "{stderr}");
    fob.write_config(&edited);
    let request = json!({
        "v": 1,
        "kind": "get",
        "operation": "read",
        "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
        "args": ["tok/default/hetzner"],
    });
    let output = fob.run_with_stdin(&["--cargo-plugin"], &format!("{request}\n"));
    let answer = texts(&output).0;
    assert!(
        answer.contains("no profile matches 'tok/default/hetzner'"),
        "{answer}"
    );
    let (stdout, stderr) = fob.ok(&["renew", "tok/default/hetzner"]);
    assert!(stdout.is_empty() && stderr.is_empty(), "{stderr}");
    assert_eq!(synced(), ["acme/dev/Admin", "tok/default/hetzner"]);
    assert_eq!(server.received_requests().await.unwrap().len(), asked);

    // The preview of a sync is what it then does: a targeted one leaves the
    // other integration, a full one drops it.
    let preview = |args: &[&str]| -> Vec<String> {
        let (stdout, _) = fob.ok(args);
        let mut ids: Vec<String> = stdout
            .lines()
            .filter_map(|l| l.strip_prefix("+ ").or(l.strip_prefix("  ")))
            .map(str::to_string)
            .collect();
        ids.sort();
        ids
    };
    let planned = preview(&["sync", "acme", "--dry-run"]);
    fob.ok(&["sync", "acme"]);
    assert_eq!(planned, ["acme/dev/Admin", "acme/dev/ReadOnly"]);
    assert_eq!(
        synced(),
        [&planned[..], &["tok/default/hetzner".into()]].concat()
    );
    let planned = preview(&["sync", "--dry-run"]);
    fob.ok(&["sync"]);
    assert_eq!(synced(), planned);

    // Signing in elsewhere: whose profiles those were no longer matters.
    fob.write_config(&edited.replace("acme.awsapps.com", "other.awsapps.com"));
    assert_eq!(listed(), "");
    // By id, by part of one, or by account.
    for query in [
        &["acme/dev/Admin"][..],
        &["dev"],
        &["--account-id", "111111111111"],
    ] {
        let args = [&["exec"], query, &["--", "true"]].concat();
        let stderr = fob.fails(&args);
        assert!(stderr.contains("no profile matches"), "{query:?}: {stderr}");
    }
    let (stdout, stderr) = fob.ok(&["sync", "--dry-run"]);
    assert!(
        stdout.is_empty() && stderr.contains("only `fob sync acme`"),
        "{stderr}"
    );
    fob.write_config(&edited);
    assert_eq!(lines(&listed()).len(), 2);

    // Nothing left at all.
    fob.write_config("");
    let (_, stderr) = fob.ok(&["sync"]);
    assert!(stderr.contains("dropping the profiles of acme"), "{stderr}");
    assert!(synced().is_empty());
    assert!(fob.fails(&["sync"]).contains("no integrations configured"));
}
