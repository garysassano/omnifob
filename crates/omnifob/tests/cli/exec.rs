//! Handing credentials to commands: variables, files, local endpoints and
//! the cache.

use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

/// Foreground issuance and SDK endpoint renewal apply the same AWS delivery
/// policy (agent `max_ttl`, `[agent]` policy, then explicit `--scope-policy`)
/// in order, keep originally captured policies even if policy files are edited
/// mid-command, preserve separate base-credential caching, record the narrowed
/// expiry in audit events, skip scoping for `console`, honor `--no-cache` and
/// capped explicit `--ttl`, and reject unsupported flags on non-AWS profiles.
#[tokio::test(flavor = "multi_thread")]
async fn aws_delivery_parity_across_foreground_and_endpoint_renewal() {
    use std::sync::{Arc, Mutex};

    let server = MockServer::start().await;
    let fob = Fob::new("aws-delivery-parity").with_server(&server);

    let agent_policy_file = fob.root.join("agent-policy.json");
    let explicit_policy_file = fob.root.join("explicit-policy.json");
    let agent_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let explicit_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}"#;
    std::fs::write(&agent_policy_file, agent_policy).unwrap();
    std::fs::write(&explicit_policy_file, explicit_policy).unwrap();

    // Base SSO role credentials last 1 hour (well above SERVE_MIN so the base
    // cache stays warm across endpoint renewal).
    let base_exp_ms = (Timestamp::now() + SignedDuration::from_hours(1)).as_millisecond();
    Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accountList": [{ "accountId": "111111111111", "accountName": "dev" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/assignment/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roleList": [{ "roleName": "Admin", "accountId": "111111111111" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roleCredentials": {
                "accessKeyId": "ASIABASE11111111",
                "secretAccessKey": "base-secret",
                "sessionToken": "base-token",
                "expiration": base_exp_ms
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-parity" })),
        )
        .mount(&server)
        .await;

    // Seeded scoped credentials expire in 4 minutes (< 5m renewal margin) so
    // the child's first GET triggers endpoint renewal; renewed credentials
    // expire in 20 minutes (> 15m SERVE_MIN) so the child's second GET reuses
    // them without extra STS calls.
    let seeded_exp = Timestamp::now() + SignedDuration::from_mins(4);
    let renewed_exp = Timestamp::now() + SignedDuration::from_mins(20);
    let seeded_exp_str = seeded_exp.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    let renewed_exp_str = renewed_exp.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();

    struct ScopedResponder {
        calls: Arc<Mutex<Vec<String>>>,
        seeded_exp: String,
        renewed_exp: String,
    }
    impl wiremock::Respond for ScopedResponder {
        fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
            let mut calls = self.calls.lock().unwrap();
            let n = calls.len();
            calls.push(String::from_utf8_lossy(&request.body).into_owned());
            let (key, exp) = match n {
                0 => ("ASIAFG1", self.seeded_exp.as_str()),
                1 => ("ASIAFG2", self.seeded_exp.as_str()),
                2 => ("ASIAREN1", self.renewed_exp.as_str()),
                3 => ("ASIAREN2", self.renewed_exp.as_str()),
                _ => ("ASIAEXTRA", self.renewed_exp.as_str()),
            };
            sts(
                "GetScopedCredentials",
                &format!(
                    "<Credentials><AccessKeyId>{key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>{exp}</Expiration></Credentials>"
                ),
            )
        }
    }

    let scope_calls = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(ScopedResponder {
            calls: scope_calls.clone(),
            seeded_exp: seeded_exp_str.clone(),
            renewed_exp: renewed_exp_str.clone(),
        })
        .mount(&server)
        .await;

    let me = std::env::current_exe().unwrap();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut cfg = format!(
        r#"[audit]
enabled = true

[agent]
max_ttl = "15m"
mark = true

[[agent.aws_policies]]
profiles = ["acme/*/*"]
policy_file = '{}'

[browsers.work]
type = "command"
command = ['{}', "browser_child_records_its_url", "--exact", "--ignored", "{{url}}"]

{}
browser = "work"

[integrations.tok]
type = "token"
preset = "hetzner"
"#,
        agent_policy_file.display(),
        me.display(),
        portal_config("acme"),
    );
    fob.write_config(&cfg);
    fob.sign_in("acme");
    fob.ok(&["sync", "acme"]);

    // 1. Run `fob exec --server --scope-policy` as an agent; the child edits
    //    both policy files on disk before triggering endpoint renewal, then
    //    requests a second time to verify held reuse.
    let edit_paths = format!(
        "{};{}",
        agent_policy_file.display(),
        explicit_policy_file.display()
    );
    let output = fob
        .command(&[
            "exec",
            "acme/dev/Admin",
            "--server",
            "--scope-policy",
            explicit_policy_file.to_str().unwrap(),
            "--",
            me.to_str().unwrap(),
            "child_fetches_container_credentials",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CLAUDECODE", "1")
        .env("OMNIFOB_E2E_EDIT_POLICIES", &edit_paths)
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("child: first HTTP/1.1 200 OK ASIAREN2"),
        "{stdout}"
    );
    assert!(
        stdout.contains("child: second HTTP/1.1 200 OK ASIAREN2"),
        "{stdout}"
    );

    // Base credentials were fetched once (base cache stayed separate from
    // scoped credentials and served the endpoint renewal).
    let base_fetches = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/federation/credentials")
            .count()
    };
    assert_eq!(base_fetches().await, 1);

    // Exactly 4 GetScopedCredentials calls: 2 foreground + 2 endpoint renewal.
    // Both pairs apply agent policy + DurationSeconds=900 first, then explicit
    // policy with no DurationSeconds second, using the originally captured
    // policies (never the edited `s3:DeleteObject` text).
    {
        let calls = scope_calls.lock().unwrap();
        assert_eq!(calls.len(), 4, "{calls:?}");
        for (idx, body) in calls.iter().enumerate() {
            assert!(
                !body.contains("DeleteObject"),
                "call {idx} read edited policy file: {body}"
            );
            assert!(
                body.contains("agent"),
                "call {idx} missing agent mark: {body}"
            );
        }
        // Hop 1 (foreground) and Hop 3 (endpoint renewal): agent policy + 900s cap.
        for idx in [0, 2] {
            assert!(
                calls[idx].contains("GetObject"),
                "call {idx}: {}",
                calls[idx]
            );
            assert!(
                calls[idx].contains("DurationSeconds=900"),
                "call {idx}: {}",
                calls[idx]
            );
        }
        // Hop 2 (foreground) and Hop 4 (endpoint renewal): explicit policy, no duration override.
        for idx in [1, 3] {
            assert!(
                calls[idx].contains("ListBucket"),
                "call {idx}: {}",
                calls[idx]
            );
            assert!(
                !calls[idx].contains("DurationSeconds="),
                "call {idx}: {}",
                calls[idx]
            );
        }
    }

    // Audit event recorded the narrowed expiry of the handed-out scoped
    // credentials (`seeded_exp_str`), not the 1-hour base expiry.
    let audit = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    let handed: Value = audit
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|e| e["event"] == "launch")
        .expect("expected launch audit event");
    assert_eq!(handed["expires_at"], seeded_exp_str, "{handed}");

    // Restore agent policy file before checking console and --no-cache.
    std::fs::write(&agent_policy_file, agent_policy).unwrap();

    // 2. `fob console` under agent cap + agent policy uses the base session
    //    directly and makes zero GetScopedCredentials calls (both as an agent
    //    opening the browser and with `--print` for a human).
    let scope_before_console = scope_calls.lock().unwrap().len();
    let opened = fob.root.join("console-opened");
    let out = fob
        .command(&["console", "acme/dev/Admin"])
        .env("CLAUDECODE", "1")
        .env("OMNIFOB_E2E_BROWSER_OUT", &opened)
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !opened.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let opened_url = std::fs::read_to_string(&opened).unwrap();
    assert!(
        opened_url.contains("SigninToken=signin-parity"),
        "{opened_url}"
    );
    let (stdout, _) = fob.ok(&["console", "acme/dev/Admin", "--print"]);
    assert!(stdout.contains("SigninToken=signin-parity"), "{stdout}");
    assert_eq!(scope_calls.lock().unwrap().len(), scope_before_console);

    // 3. Forced refresh (`--no-cache`) re-fetches base credentials (+1) and
    //    re-applies the agent policy (+1).
    let base_before_no_cache = base_fetches().await;
    let out = fob.run_as_agent(&[
        "exec",
        "acme/dev/Admin",
        "--no-cache",
        "--",
        me.to_str().unwrap(),
        "child_prints_its_environment",
        "--exact",
        "--ignored",
    ]);
    assert!(out.status.success(), "{}", texts(&out).1);
    assert_eq!(base_fetches().await, base_before_no_cache + 1);
    assert_eq!(scope_calls.lock().unwrap().len(), scope_before_console + 1);

    // 4. Unsupported options on non-AWS profiles fail with 125 before fetching.
    for args in [
        &[
            "exec",
            "tok/default/token",
            "--scope-policy",
            explicit_policy_file.to_str().unwrap(),
            "--",
            "true",
        ][..],
        &["exec", "tok/default/token", "--server", "--", "true"][..],
    ] {
        let out = fob.run(args);
        assert_eq!(out.status.code(), Some(125), "{:?}", texts(&out));
    }

    // 5. Explicit `--ttl` on a configurable-TTL AWS command profile is capped
    //    at `[agent] max_ttl` (900s).
    #[cfg(unix)]
    {
        let ttl_log = fob.root.join("ttl.txt");
        let helper_json = fob.root.join("helper.json");
        std::fs::write(
            &helper_json,
            format!(
                "{{\"Version\":1,\"AccessKeyId\":\"ASIACMD\",\"SecretAccessKey\":\"s\",\"SessionToken\":\"t\",\"Expiration\":\"{renewed_exp_str}\"}}"
            ),
        )
        .unwrap();
        cfg.push_str(&format!(
            "\n[integrations.cmdaws]\ntype = \"command\"\nname = \"helper\"\nformat = \"credential-process\"\nregion = \"eu-west-1\"\nttl = \"1h\"\ncommand = [\"/bin/sh\", \"-c\", \"printf '%s' \\\"$OMNIFOB_TTL_SECONDS\\\" > '{}'; cat '{}'\"]\n",
            ttl_log.display(),
            helper_json.display()
        ));
        fob.write_config(&cfg);
        let out = fob.run_as_agent(&[
            "exec",
            "cmdaws/default/helper",
            "--ttl",
            "45m",
            "--",
            "true",
        ]);
        assert!(out.status.success(), "{}", texts(&out).1);
        assert_eq!(std::fs::read_to_string(&ttl_log).unwrap(), "900");
    }
}
