//! Handing credentials to commands: variables, files, local endpoints and
//! the cache.

use std::path::Path;

#[cfg(unix)]
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(unix)]
use crate::support::sts;
use crate::support::{
    FOB, Fob, assume_role, error_line, exec_child, mount_device_sign_in, mount_portal,
    mount_role_credentials, pairs, portal_config, synced_portal, texts,
};

#[tokio::test(flavor = "multi_thread")]
async fn credential_process_output_names_the_account() {
    let (fob, _server) = synced_portal("creds").await;
    let (stdout, _) = fob.ok(&["creds", "acme/prod/Admin", "--format", "credential-process"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["Version"], 1);
    assert_eq!(value["AccessKeyId"], "ASIA222222222222");
    assert_eq!(value["SecretAccessKey"], "role-secret");
    assert_eq!(value["SessionToken"], "role-session");
    assert_eq!(value["Expiration"], "2100-01-01T00:00:00Z");
    assert_eq!(value["AccountId"], "222222222222");
    // Cached under the profile.
    assert!(fob.secret("credentials/acme/prod/Admin").exists());
}

/// `fob console`'s options reach the federation endpoint and the URL, and
/// `--copy` hands the URL to the clipboard tool, but not over SSH under an
/// agent, where it would go through the agent's terminal.
#[tokio::test(flavor = "multi_thread")]
async fn console_options_shape_the_sign_in() {
    let (fob, server) = synced_portal("console-options").await;
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-1" })),
        )
        .mount(&server)
        .await;
    let (stdout, _) = fob.ok(&[
        "console",
        "acme/dev/Admin",
        "--print",
        "--service",
        "ec2",
        "--region",
        "eu-west-1",
        "--duration",
        "8h",
    ]);
    let url = pairs(stdout.trim());
    assert_eq!(url["SigninToken"], "signin-1", "{stdout}");
    assert!(
        url["Destination"].ends_with("/ec2/home?region=eu-west-1"),
        "{stdout}"
    );
    let requests = server.received_requests().await.unwrap();
    let body = requests
        .iter()
        .rfind(|r| r.url.path() == "/federation")
        .map(|r| pairs(&String::from_utf8_lossy(&r.body)))
        .unwrap();
    assert_eq!(body["SessionDuration"], "28800", "{body:?}");
    let stderr = fob.fails(&["console", "acme/dev/Admin", "--print", "--duration", "13h"]);
    assert!(stderr.contains("15 minutes to 12 hours"), "{stderr}");
    let stderr = fob.fails(&[
        "console",
        "acme/dev/Admin",
        "--print",
        "--region",
        "x.example#",
    ]);
    assert!(stderr.contains("x.example#"), "{stderr}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = fob.root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let clip = fob.root.join("clip");
        for tool in ["pbcopy", "wl-copy"] {
            let path = bin.join(tool);
            std::fs::write(&path, format!("#!/bin/sh\ncat > '{}'\n", clip.display())).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = fob
            .command(&["console", "acme/dev/Admin", "--copy"])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .unwrap();
        let (_, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("copied the console sign-in URL"),
            "{stderr}"
        );
        let copied = std::fs::read_to_string(&clip).unwrap();
        assert!(copied.contains("SigninToken=signin-1"), "{copied}");
    }
    let output = fob
        .command(&["console", "acme/dev/Admin", "--copy"])
        .env("CLAUDECODE", "1")
        .env("SSH_CONNECTION", "10.0.0.1 1 10.0.0.2 22")
        .output()
        .unwrap();
    let error = error_line(&output);
    assert_eq!(error["code"], "use_exec", "{error}");
    assert_eq!(error["run"], "fob console acme/dev/Admin", "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_integration_runs_its_program_and_caches_by_expiry() {
    let (fob, server) = synced_portal("command").await;
    // `fob creds` itself is the helper: it runs on every platform and
    // prints the AWS credential_process format.
    let mut config = portal_config("acme");
    config.push_str(&format!(
        "\n[integrations.wrapped]\ntype = \"command\"\ncommand = ['{FOB}', \"creds\", \"acme/prod/Admin\", \"--format\", \"credential-process\", \"--no-cache\"]\nformat = \"credential-process\"\nregion = \"eu-west-1\"\n"
    ));
    fob.write_config(&config);
    let stderr = fob.ok(&["login", "wrapped"]).1;
    assert!(stderr.contains("has nothing to sign in to"), "{stderr}");
    let (list, _) = fob.ok(&["list", "wrapped"]);
    assert!(list.contains("wrapped/default/fob"), "{list}");
    let fetches = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/federation/credentials")
            .count()
    };
    let before = fetches().await;
    for _ in 0..2 {
        let (stdout, _) = fob.ok(&["creds", "wrapped/default/fob"]);
        let value: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(value["env"]["AWS_ACCESS_KEY_ID"], "ASIA222222222222");
        assert_eq!(value["env"]["AWS_ACCOUNT_ID"], "222222222222");
        assert_eq!(value["env"]["AWS_REGION"], "eu-west-1");
        assert_eq!(value["expires_at"], "2100-01-01T00:00:00Z");
    }
    // The program ran once; the second call came from the cache.
    assert_eq!(fetches().await, before + 1);
    let stderr = fob.fails(&["creds", "wrapped/default/fob", "--ttl", "30m"]);
    assert!(stderr.contains("set `ttl` on 'wrapped'"), "{stderr}");
}

/// Cached credentials are used only for what they were asked for: not once
/// the config behind an unchanged profile id changes, synced or not, nor
/// after another sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn cached_credentials_are_used_only_for_the_request_they_answered() {
    let (fob, server) = synced_portal("cache-binding").await;
    let config = |account: &str, extra: &str| {
        format!(
            "{}\n[integrations.wrapped]\ntype = \"command\"\ncommand = ['{FOB}', \"creds\", \"acme/{account}/Admin\", \"--format\", \"credential-process\", \"--no-cache\"]\nformat = \"credential-process\"\n{extra}",
            portal_config("acme")
        )
    };
    let fetches = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/federation/credentials")
            .count()
    };
    let creds = |config_file: &Path, state: &str, profile: &str| -> Value {
        let output = fob
            .command(&["creds", profile])
            .env("OMNIFOB_CONFIG", config_file)
            .env("XDG_STATE_HOME", fob.root.join(state))
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let here = fob.config_file();
    let mut asked = fetches().await;
    // Each change is fetched at its first use, and kept for the second.
    for (account, extra, sync, key, region) in [
        ("prod", "", true, "ASIA222222222222", None),
        ("dev", "", false, "ASIA111111111111", None),
        ("prod", "", true, "ASIA222222222222", None),
        (
            "prod",
            "region = \"eu-west-3\"\n",
            false,
            "ASIA222222222222",
            Some("eu-west-3"),
        ),
    ] {
        fob.write_config(&config(account, extra));
        if sync {
            fob.ok(&["sync"]);
        }
        for _ in 0..2 {
            let value = creds(&here, "state", "wrapped/default/fob");
            assert_eq!(value["env"]["AWS_ACCESS_KEY_ID"], key, "{account} {extra}");
            assert_eq!(value["env"]["AWS_REGION"].as_str(), region);
        }
        asked += 1;
        assert_eq!(fetches().await, asked, "{account} {extra}");
    }
    // What only fob itself uses keeps them.
    fob.write_config(&config(
        "prod",
        "region = \"eu-west-3\"\ntimeout = \"20s\"\nconsole = \"https://console.example.test/\"\n",
    ));
    creds(&here, "state", "wrapped/default/fob");
    assert_eq!(fetches().await, asked);

    // Another config, sharing the state directory and the keychain.
    let other = fob.root.join("other.toml");
    std::fs::write(&other, config("dev", "")).unwrap();
    let value = creds(&other, "state", "wrapped/default/fob");
    assert_eq!(value["env"]["AWS_ACCESS_KEY_ID"], "ASIA111111111111");
    let value = creds(&here, "state", "wrapped/default/fob");
    assert_eq!(value["env"]["AWS_ACCESS_KEY_ID"], "ASIA222222222222");

    // The same config with another state directory shares the keychain's
    // credentials, and learns there of a sign-in replaced elsewhere.
    std::fs::create_dir_all(fob.root.join("state-2")).unwrap();
    let synced = fob
        .command(&["sync"])
        .env("XDG_STATE_HOME", fob.root.join("state-2"))
        .output()
        .unwrap();
    assert!(synced.status.success(), "{:?}", texts(&synced));
    creds(&here, "state", "acme/dev/Admin");
    let asked = fetches().await;
    creds(&here, "state-2", "acme/dev/Admin");
    assert_eq!(fetches().await, asked);
    mount_device_sign_in(&server).await;
    fob.ok(&["login", "acme", "--force", "--device-code", "--no-browser"]);
    creds(&here, "state-2", "acme/dev/Admin");
    assert_eq!(fetches().await, asked + 1);
    creds(&here, "state", "acme/dev/Admin");
    assert_eq!(fetches().await, asked + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_tells_its_own_failures_from_the_command() {
    let (fob, _server) = synced_portal("exec-status").await;
    let status = |args: &[&str]| fob.run(args).status.code();
    assert_eq!(
        status(&["exec", "nothing-matches", "--", "true"]),
        Some(125)
    );
    assert_eq!(
        status(&["exec", "acme/prod/Admin", "--", "fob-e2e-no-such-command"]),
        Some(127)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_serves_aws_credentials_from_a_loopback_endpoint() {
    let (fob, _server) = synced_portal("exec-server").await;
    let me = std::env::current_exe().unwrap();
    let output = fob
        .command(&[
            "exec",
            "acme/dev/Admin",
            "--server",
            "--",
            me.to_str().unwrap(),
            "child_fetches_container_credentials",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("AWS_ACCESS_KEY_ID", "stale")
        .env("AWS_PROFILE", "stale")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let printed: Vec<&str> = stdout
        .lines()
        .filter_map(|l| l.split_once("child: ").map(|(_, v)| v))
        .collect();
    assert_eq!(
        printed,
        [
            "AWS_ACCESS_KEY_ID unset",
            "loopback true",
            "wrong token HTTP/1.1 401 Unauthorized",
            "right token HTTP/1.1 200 OK",
            "AccessKeyId ASIA111111111111",
            "AccountId 111111111111",
            "Expiration true",
        ]
    );
    // Only AWS profiles have one.
    let output = fob.run(&["exec", "acme/dev/Admin", "--token-file", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
}

/// `--server` hands out what the command got, asked for and narrowed once,
/// and refuses what the SDKs could not use before the command runs.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_endpoint_starts_with_the_credentials_the_command_has() {
    let server = MockServer::start().await;
    let fob = Fob::new("exec-seeded").with_server(&server);
    let (log, answer) = (fob.root.join("log"), fob.root.join("answer"));
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\naccount = \"dev\"\nname = \"admin\"\nformat = \"credential-process\"\nregion = \"eu-west-1\"\nttl = \"1h\"\ncommand = [\"/bin/sh\", \"-c\", \"echo run >> '{}'; cat '{}'\"]\n",
        log.display(),
        answer.display()
    ));
    let answers = |extra: &str| {
        let body = format!(
            "{{\"Version\":1,\"AccessKeyId\":\"ASIAHELPER\",\"SecretAccessKey\":\"s\",\"AccountId\":\"111111111111\"{extra}}}"
        );
        std::fs::write(&answer, body).unwrap();
        let _ = std::fs::remove_file(&log);
    };
    let runs = || std::fs::read_to_string(&log).unwrap().lines().count();
    let me = std::env::current_exe().unwrap();
    let serve = |args: &[&str]| {
        let child = [
            "--",
            me.to_str().unwrap(),
            "child_fetches_container_credentials",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ];
        let output = fob.run(&[&["exec", "c/dev/admin", "--server"], args, &child].concat());
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        stdout
    };

    // Credentials that do not say when they end, and some for a lifetime of
    // their own, neither of which is cached.
    let in_30_minutes = Timestamp::now() + SignedDuration::from_mins(30);
    for (extra, args) in [
        (",\"SessionToken\":\"t\"".to_string(), &[][..]),
        (
            format!(",\"SessionToken\":\"t\",\"Expiration\":\"{in_30_minutes}\""),
            &["--ttl", "30m"][..],
        ),
    ] {
        answers(&extra);
        let stdout = serve(args);
        assert!(stdout.contains("child: AccessKeyId ASIAHELPER"), "{stdout}");
        assert!(stdout.contains("child: Expiration true"), "{stdout}");
        assert_eq!(runs(), 1, "{args:?}");
    }

    // One policy, applied once.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(sts(
            "GetScopedCredentials",
            "<Credentials><AccessKeyId>ASIASCOPED</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let policy = fob.root.join("policy.json");
    std::fs::write(&policy, r#"{"Version":"2012-10-17","Statement":[]}"#).unwrap();
    let stdout = serve(&["--scope-policy", policy.to_str().unwrap()]);
    assert!(stdout.contains("child: AccessKeyId ASIASCOPED"), "{stdout}");

    // Long-lived keys have no session token.
    answers("");
    let ran = fob.root.join("ran");
    let output = fob.run(&[
        "exec",
        "c/dev/admin",
        "--server",
        "--no-cache",
        "--",
        "touch",
        ran.to_str().unwrap(),
    ]);
    let (_, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(
        stderr.contains("serves temporary credentials only"),
        "{stderr}"
    );
    assert!(!ran.exists());
}

/// kubectl's exec plugin output, which agents may run since kubectl reads it.
#[tokio::test(flavor = "multi_thread")]
async fn creds_write_an_eks_exec_credential() {
    let (fob, _server) = synced_portal("k8s").await;
    let output = fob
        .command(&["creds", "acme/dev/Admin", "--format", "k8s-exec", "--cluster", "dev"])
        .env("CLAUDECODE", "1")
        .env(
            "KUBERNETES_EXEC_INFO",
            r#"{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","spec":{"interactive":false}}"#,
        )
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["kind"], "ExecCredential");
    assert_eq!(value["apiVersion"], "client.authentication.k8s.io/v1beta1");
    assert!(
        value["status"]["token"]
            .as_str()
            .unwrap()
            .starts_with("k8s-aws-v1.")
    );
    assert!(value["status"]["expirationTimestamp"].is_string());
    // The cluster is part of the token; Google's format is for Google.
    let (_, stderr) = texts(&fob.run(&["creds", "acme/dev/Admin", "--format", "k8s-exec"]));
    assert!(stderr.contains("--cluster"), "{stderr}");
    let (_, stderr) = texts(&fob.run(&["creds", "acme/dev/Admin", "--format", "gcp-executable"]));
    assert!(stderr.contains("Google Cloud profiles"), "{stderr}");
}

/// What an earlier `fob use` or another tool left in the shell does not
/// reach the command next to the new profile's credentials.
#[tokio::test(flavor = "multi_thread")]
async fn exec_leaves_no_stale_variables_in_the_command() {
    let (fob, _server) = synced_portal("exec-stale").await;
    let printed = exec_child(
        &fob,
        "acme/dev/Admin",
        &[
            // An R2 profile's `fob use`, and a variable it set.
            ("OMNIFOB_VARS", "AWS_ENDPOINT_URL_S3,CLOUDFLARE_API_TOKEN"),
            (
                "AWS_ENDPOINT_URL_S3",
                "https://acct.r2.cloudflarestorage.com",
            ),
            ("CLOUDFLARE_API_TOKEN", "stale"),
            // Set by another tool, not by fob.
            ("AWS_SECURITY_TOKEN", "stale"),
            ("OMNIFOB_EXPIRES_AT", "2000-01-01T00:00:00Z"),
            ("UNRELATED", "kept"),
        ],
        &[
            "AWS_ACCESS_KEY_ID",
            "AWS_SESSION_TOKEN",
            "AWS_ENDPOINT_URL_S3",
            "AWS_SECURITY_TOKEN",
            "CLOUDFLARE_API_TOKEN",
            "OMNIFOB_VARS",
            "OMNIFOB_EXPIRES_AT",
            "UNRELATED",
        ],
    );
    assert_eq!(
        printed,
        [
            "AWS_ACCESS_KEY_ID=ASIA111111111111",
            "AWS_SESSION_TOKEN=role-session",
            "AWS_ENDPOINT_URL_S3 unset",
            "AWS_SECURITY_TOKEN unset",
            "CLOUDFLARE_API_TOKEN unset",
            "OMNIFOB_VARS unset",
            "OMNIFOB_EXPIRES_AT=2100-01-01T00:00:00Z",
            "UNRELATED=kept",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_hands_the_account_and_region_to_the_command() {
    let (fob, _server) = synced_portal("exec").await;
    let printed = exec_child(
        &fob,
        "acme/dev/Admin",
        &[],
        &[
            "AWS_ACCESS_KEY_ID",
            "AWS_ACCOUNT_ID",
            "AWS_REGION",
            "OMNIFOB_PROFILE",
        ],
    );
    assert_eq!(
        printed,
        [
            "AWS_ACCESS_KEY_ID=ASIA111111111111",
            "AWS_ACCOUNT_ID=111111111111",
            "AWS_REGION=eu-central-1",
            "OMNIFOB_PROFILE=acme/dev/Admin",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ttl_request_leaves_the_cache_alone() {
    let server = MockServer::start().await;
    let fob = Fob::new("ttl").with_server(&server);
    fob.write_config(&format!(
        r#"{}
[integrations.acme.chained.deploy]
via_account_id = "111111111111"
via_role = "Admin"
role_name = "Deploy"
accounts = ["333333333333"]
duration = "1h"
"#,
        portal_config("acme")
    ));
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    mount_role_credentials(&server).await;
    // One request of each length: the third `creds` is served from the cache.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=AssumeRole"))
        .and(body_string_contains("DurationSeconds=3600"))
        .respond_with(assume_role("ASIAFULL"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=AssumeRole"))
        .and(body_string_contains("DurationSeconds=900"))
        .respond_with(assume_role("ASIATTL"))
        .expect(1)
        .mount(&server)
        .await;
    fob.ok(&["sync"]);
    let key = |args: &[&str]| {
        let (stdout, _) = fob.ok(args);
        let value: Value = serde_json::from_str(&stdout).unwrap();
        value["env"]["AWS_ACCESS_KEY_ID"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(key(&["creds", "acme/333333333333/Deploy"]), "ASIAFULL");
    assert_eq!(
        key(&["creds", "acme/333333333333/Deploy", "--ttl", "15m"]),
        "ASIATTL"
    );
    assert_eq!(key(&["creds", "acme/333333333333/Deploy"]), "ASIAFULL");
    server.verify().await;
}

#[test]
fn an_integration_opens_in_its_browser() {
    let fob = Fob::new("browser");
    let me = std::env::current_exe().unwrap();
    fob.write_config(&format!(
        r#"
[browsers.work]
type = "command"
command = ['{}', "browser_child_records_its_url", "--exact", "--ignored", "{{url}}"]

[integrations.status]
type = "token"
console = "https://console.example.test/home?a=1&b=two words"
browser = "work"

[integrations.status.secrets]
token = ["STATUS_TOKEN"]
"#,
        me.display()
    ));
    let out = fob.root.join("opened");
    fob.ok(&["sync"]);
    let output = fob
        .command(&["console", "status"])
        .env("OMNIFOB_E2E_BROWSER_OUT", &out)
        .env("OMNIFOB_VAULT_PASSPHRASE", "a vault passphrase")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    // The browser runs on its own; fob does not wait for it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !out.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "https://console.example.test/home?a=1&b=two words passphrase=false"
    );
}
