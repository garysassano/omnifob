//! Picking a profile by id, part of one, account, role or directory.

use std::path::Path;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{lines, portal_config, synced_portal, texts};

#[tokio::test(flavor = "multi_thread")]
async fn ambiguous_queries_list_the_matches() {
    let (fob, _server) = synced_portal("ambiguous").await;
    let stderr = fob.fails(&["creds", "Admin"]);
    assert!(
        stderr.contains(
            "'Admin' matches 2 profiles: acme/dev/Admin, acme/prod/Admin; name one in full"
        ) || stderr.contains(
            "'Admin' matches 2 profiles: acme/prod/Admin, acme/dev/Admin; name one in full"
        ),
        "{stderr}"
    );
    let stderr = fob.fails(&["env", "--shell", "bash"]);
    assert!(
        stderr.contains("name a profile; `fob list` shows them"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn profiles_are_picked_by_account_and_role() {
    let (fob, _server) = synced_portal("by-account").await;
    let key = |args: &[&str]| {
        let mut all = vec!["creds", "--format", "credential-process"];
        all.extend_from_slice(args);
        let (stdout, _) = fob.ok(&all);
        serde_json::from_str::<Value>(&stdout).unwrap()["AccessKeyId"].clone()
    };
    assert_eq!(
        key(&["--account-id", "111111111111", "--role", "admin"]),
        "ASIA111111111111"
    );
    assert_eq!(key(&["--account-id", "222222222222"]), "ASIA222222222222");
    let stderr = fob.fails(&["creds", "--role", "Admin"]);
    assert!(
        stderr.contains("'--role Admin' matches 2 profiles"),
        "{stderr}"
    );
    let stderr = fob.fails(&["creds", "--account-id", "333333333333"]);
    assert!(
        stderr.contains("no profile matches '--account-id 333333333333'"),
        "{stderr}"
    );
    assert!(
        fob.fails(&["creds", "acme", "--role", "Admin"])
            .contains("cannot be used with")
    );
    // An account and role that name one profile are exact enough for an agent.
    let output = fob.run_as_agent(&[
        "creds",
        "--account-id",
        "222222222222",
        "--role",
        "Admin",
        "--format",
        "credential-process",
    ]);
    assert!(output.status.success(), "{:?}", texts(&output));
    // `check` and `revoke` take them too. The mock has no STS, so the check
    // fails, but for the profile they named.
    let output = fob.run(&["check", "--account-id", "222222222222", "--json"]);
    let checked: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(
        checked["results"][0]["profile"], "acme/prod/Admin",
        "{checked}"
    );
    assert!(
        fob.fails(&["check", "--integration", "acme", "--role", "Admin"])
            .contains("cannot be used with")
    );
    assert!(fob.secret("credentials/acme/prod/Admin").exists());
    let (_, stderr) = fob.ok(&["revoke", "--account-id", "222222222222"]);
    assert!(
        stderr.contains("cleared the cache for acme/prod/Admin"),
        "{stderr}"
    );
    assert!(!fob.secret("credentials/acme/prod/Admin").exists());
    assert!(fob.secret("credentials/acme/dev/Admin").exists());
    assert!(
        fob.fails(&["revoke", "--all", "--role", "Admin"])
            .contains("cannot be used with")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_picks_its_default_profile() {
    let (fob, server) = synced_portal("directories").await;
    let project = fob.root.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    let mut config = portal_config("acme");
    config.push_str(&format!(
        "\n[directories]\n'{}' = \"acme/prod/Admin\"\n'{}' = \"acme/dev/Admin\"\n",
        fob.root.display(),
        project.join("src").display()
    ));
    fob.write_config(&config);
    let env_in = |dir: &Path| {
        let output = fob
            .command(&["env", "--shell", "bash"])
            .current_dir(dir)
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        stdout
    };
    assert!(env_in(&project).contains("ASIA222222222222"));
    // The longest directory wins.
    assert!(env_in(&project.join("src")).contains("ASIA111111111111"));
    // A named profile still wins over the directory's.
    let output = fob
        .command(&["env", "acme/dev/Admin", "--shell", "bash"])
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(texts(&output).0.contains("ASIA111111111111"));
    // `fob console` opens the directory's profile too.
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-1" })),
        )
        .mount(&server)
        .await;
    let output = fob
        .command(&["console", "--print"])
        .current_dir(&project)
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(
        stdout.contains("SigninToken=signin-1"),
        "{stdout}\n{stderr}"
    );
    let sessions: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/federation")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect();
    assert!(
        sessions.len() == 1 && sessions[0].contains("ASIA222222222222"),
        "{sessions:?}"
    );
    // An agent has to name it, and is told which one it is.
    let output = fob
        .command(&["exec", "--", "true"])
        .env("CLAUDECODE", "1")
        .current_dir(&project)
        .output()
        .unwrap();
    let stderr = texts(&output).1;
    assert!(!output.status.success());
    assert!(
        stderr.contains("name a profile by its full id; this directory's default")
            && stderr.contains("is acme/prod/Admin"),
        "{stderr}"
    );
    // A default that is not a profile says so.
    let mut config = portal_config("acme");
    config.push_str(&format!(
        "\n[directories]\n'{}' = \"acme/gone/Admin\"\n",
        project.display()
    ));
    fob.write_config(&config);
    let output = fob
        .command(&["env", "--shell", "bash"])
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(
        texts(&output)
            .1
            .contains("acme/gone/Admin, the default profile of"),
        "{:?}",
        texts(&output)
    );
}

/// `fob list` labels each profile's environment and access level, from
/// `[[labels]]` or guessed from its id, says where each came from, and
/// notes integrations whose sign-in lapsed; scripts reading plain output
/// still get bare ids.
#[tokio::test(flavor = "multi_thread")]
async fn profiles_are_listed_with_labels_and_sign_in_state() {
    let (fob, _server) = synced_portal("labels").await;
    let mut config = portal_config("acme");
    config.push_str(
        "\n[[labels]]\nprofiles = [\"acme/prod/*\"]\nenv = \"production\"\naccess = \"read\"\n",
    );
    fob.write_config(&config);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let profiles = &body["profiles"];
    let dev = &profiles[0];
    assert_eq!(dev["id"], "acme/dev/Admin");
    assert_eq!(dev["env"], "dev", "{dev}");
    assert_eq!(dev["env_source"], "name", "{dev}");
    assert_eq!(dev["access"], "admin", "{dev}");
    assert_eq!(dev["access_source"], "name", "{dev}");
    assert_eq!(dev["sign_in"], "signed_in", "{dev}");
    let prod = &profiles[1];
    assert_eq!(prod["env"], "production", "{prod}");
    assert_eq!(prod["env_source"], "config", "{prod}");
    assert_eq!(prod["access"], "read", "{prod}");
    assert_eq!(prod["access_source"], "config", "{prod}");

    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);
    let output = fob.run_as_agent(&["list"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        lines(&stdout),
        [
            "acme/dev/Admin   dev?        admin?",
            "acme/prod/Admin  production  read"
        ]
    );
    assert!(stderr.contains("? marks a guess"), "{stderr}");

    std::fs::remove_file(fob.secret("aws-sso/acme/token")).unwrap();
    let (stdout, _) = texts(&fob.run_as_agent(&["list"]));
    assert!(lines(&stdout)[0].ends_with("(signed out)"), "{stdout}");
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["profiles"][0]["sign_in"], "signed_out");
}

/// `fob list` puts the profiles of integrations that are signed in before
/// those of signed-out ones, whatever their names; `--account` keeps its own
/// order.
#[tokio::test(flavor = "multi_thread")]
async fn signed_in_integrations_are_listed_first() {
    let (fob, _server) = synced_portal("list-order").await;
    // `aaa` sorts first, and is synced, then signed out.
    fob.write_config(&format!(
        "{}\n{}",
        portal_config("aaa"),
        portal_config("acme")
    ));
    fob.sign_in("aaa");
    fob.ok(&["sync", "aaa"]);
    std::fs::remove_file(fob.secret("aws-sso/aaa/token")).unwrap();

    let expected = [
        "acme/dev/Admin",
        "acme/prod/Admin",
        "aaa/dev/Admin",
        "aaa/prod/Admin",
    ];
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), expected);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let ids: Vec<&str> = body["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, expected);
    let (stdout, _) = fob.ok(&["list", "admin"]);
    assert_eq!(lines(&stdout), expected);
}
