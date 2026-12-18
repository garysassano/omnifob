//! End-to-end tests: each runs the built `fob` binary against its own
//! scratch config, state directory and plaintext test store
//! (`OMNIFOB_KEYRING=test-plaintext-files:<dir>`), with every provider call
//! sent to a local mock (`OMNIFOB_AWS_ENDPOINT`, `OMNIFOB_AZURE_ENDPOINT`,
//! `OMNIFOB_GOOGLE_ENDPOINT`, `OMNIFOB_CLOUDFLARE_API` and `_DASH`). Nothing
//! touches the real keychain, a browser or the network beyond localhost, so
//! the tests run in parallel; browser sign-ins are answered on fob's
//! loopback listener as the browser would.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const FOB: &str = env!("CARGO_BIN_EXE_fob");
const START_URL: &str = "https://acme.awsapps.com/start";

/// One isolated fob installation in a scratch directory, removed on drop.
struct Fob {
    root: PathBuf,
    endpoint: Option<String>,
    /// Variables set for every command, such as the endpoints of providers
    /// other than AWS.
    vars: Vec<(String, String)>,
}

/// Makes a cached entry's credentials `issued` minutes old, with `left`
/// minutes to go.
fn age(entry: &mut Value, issued: i64, left: i64) {
    let now = Timestamp::now();
    let creds = &mut entry["credentials"];
    assert!(creds.is_object(), "no credentials in the entry");
    creds["issued_at"] = json!(now - SignedDuration::from_mins(issued));
    creds["expires_at"] = json!(now + SignedDuration::from_mins(left));
}

impl Fob {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("omnifob-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("aws")).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        Self {
            root,
            endpoint: None,
            vars: Vec::new(),
        }
    }

    /// Sets `name` to `value` for every command.
    fn with_var(mut self, name: &str, value: &str) -> Self {
        self.vars.push((name.to_string(), value.to_string()));
        self
    }

    /// Stores `value` under the keychain key `key`, as a provider would.
    /// Makes a profile's cached credentials `issued` minutes old, with
    /// `left` minutes to go.
    fn age_credentials(&self, profile: &str, issued: i64, left: i64) {
        let file = self.secret(&format!("credentials/{profile}"));
        let mut entry: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        age(&mut entry, issued, left);
        std::fs::write(file, entry.to_string()).unwrap();
    }

    fn put_secret(&self, key: &str, value: &Value) {
        std::fs::create_dir_all(self.keyring()).unwrap();
        std::fs::write(self.secret(key), value.to_string()).unwrap();
    }

    /// Runs fob with `stdin` as its input, expecting success; returns
    /// stdout and stderr.
    fn ok_with_stdin(&self, args: &[&str], stdin: &str) -> (String, String) {
        let output = self.run_with_stdin(args, stdin);
        let (stdout, stderr) = texts(&output);
        assert!(
            output.status.success(),
            "fob {args:?} failed\nstdout: {stdout}\nstderr: {stderr}"
        );
        (stdout, stderr)
    }

    /// Runs fob with `stdin` as its input.
    fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Output {
        use std::io::Write;
        let mut child = self
            .command(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Sends every AWS call to `server`.
    fn with_server(mut self, server: &MockServer) -> Self {
        self.endpoint = Some(server.uri());
        self
    }

    fn config_file(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn keyring(&self) -> PathBuf {
        self.root.join("keyring")
    }

    fn aws_config(&self) -> PathBuf {
        self.root.join("aws").join("config")
    }

    fn write_config(&self, text: &str) {
        std::fs::write(self.config_file(), text).unwrap();
    }

    /// The store's file for a keychain key, as the test store names it.
    fn secret(&self, key: &str) -> PathBuf {
        self.keyring()
            .join(omnifob_core::files::encode_key_filename(key))
    }

    /// Stores an Identity Center sign-in for `integration`, valid until 2100,
    /// as `fob login` would.
    fn sign_in(&self, integration: &str) {
        std::fs::create_dir_all(self.keyring()).unwrap();
        let token = json!({
            "start_url": START_URL,
            "region": "eu-west-1",
            "access_token": "access-1",
            "expires_at": "2100-01-01T00:00:00Z",
            "refresh_token": null,
            "client_id": "client-1",
            "client_secret": "client-secret-1",
            "client_expires_at": "2100-01-01T00:00:00Z",
        });
        std::fs::write(
            self.secret(&format!("aws-sso/{integration}/token")),
            token.to_string(),
        )
        .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(FOB);
        cmd.args(args);
        // Nothing from the developer's or the CI runner's setup leaks in.
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy();
            let proxy = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
                .iter()
                .any(|p| name.eq_ignore_ascii_case(p));
            // Agents' markers too, so the tests run alike under an agent.
            let agent = omnifob::AGENT_MARKERS.contains(&&*name);
            // Where a browser sign-in opens is decided from these.
            let remote =
                ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "CODESPACES"].contains(&&*name);
            if name.starts_with("AWS_")
                || name.starts_with("OMNIFOB_")
                || name.starts_with("AZURE_")
                || name.starts_with("ARM_")
                || name.starts_with("GOOGLE_")
                || name.starts_with("CLOUDSDK_")
                || name.starts_with("CLOUDFLARE_")
                || remote
                || name == "COMPLETE"
                // Where installed agent skills are looked for.
                || ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME"].contains(&&*name)
                || proxy
                || agent
            {
                cmd.env_remove(&*name);
            }
        }
        // A proxy must not get between fob and the local mock.
        cmd.env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost");
        // A home of its own, so skills installed on the machine stay out.
        cmd.env("HOME", self.home()).env("USERPROFILE", self.home());
        cmd.env("OMNIFOB_CONFIG", self.config_file())
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env(
                "OMNIFOB_KEYRING",
                format!("test-plaintext-files:{}", self.keyring().display()),
            )
            .env("AWS_CONFIG_FILE", self.aws_config());
        if let Some(endpoint) = &self.endpoint {
            cmd.env("OMNIFOB_AWS_ENDPOINT", endpoint);
        }
        cmd.envs(self.vars.iter().map(|(k, v)| (k, v)));
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("running fob")
    }

    /// Runs fob as Claude Code runs commands.
    fn run_as_agent(&self, args: &[&str]) -> Output {
        self.command(args)
            .env("CLAUDECODE", "1")
            .output()
            .expect("running fob")
    }

    /// Runs fob, expecting success; returns stdout and stderr.
    fn ok(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args);
        let (stdout, stderr) = texts(&output);
        assert!(
            output.status.success(),
            "fob {args:?} failed\nstdout: {stdout}\nstderr: {stderr}"
        );
        (stdout, stderr)
    }

    /// Runs fob, expecting failure; returns stderr.
    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let (stdout, stderr) = texts(&output);
        assert!(
            !output.status.success(),
            "fob {args:?} succeeded\nstdout: {stdout}\nstderr: {stderr}"
        );
        stderr
    }
}

impl Drop for Fob {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// stdout and stderr, with Windows line endings made Unix ones.
fn texts(output: &Output) -> (String, String) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).replace("\r\n", "\n");
    (text(&output.stdout), text(&output.stderr))
}

fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn portal_config(name: &str) -> String {
    format!(
        r#"[integrations.{name}]
type = "aws-sso"
start_url = "{START_URL}"
sso_region = "eu-west-1"
region = "eu-central-1"
"#
    )
}

/// The portal assigns `Admin` in each of `accounts` (id, name).
async fn mount_portal(server: &MockServer, accounts: &[(&str, &str)]) {
    let list: Vec<Value> = accounts
        .iter()
        .map(|(id, name)| json!({ "accountId": id, "accountName": name }))
        .collect();
    Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "accountList": list })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/assignment/roles"))
        .respond_with(|r: &Request| {
            let account = query(r, "account_id");
            ResponseTemplate::new(200).set_body_json(json!({
                "roleList": [{ "roleName": "Admin", "accountId": account }]
            }))
        })
        .mount(server)
        .await;
}

fn query(request: &Request, name: &str) -> String {
    request
        .url
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// `GetRoleCredentials`: the access key names the account it is for.
async fn mount_role_credentials(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(|r: &Request| {
            let account = query(r, "account_id");
            ResponseTemplate::new(200).set_body_json(json!({
                "roleCredentials": {
                    "accessKeyId": format!("ASIA{account}"),
                    "secretAccessKey": "role-secret",
                    "sessionToken": "role-session",
                    "expiration": 4_102_444_800_000i64,
                }
            }))
        })
        .mount(server)
        .await;
}

/// An STS `AssumeRole` response with access key `key`.
fn assume_role(key: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>{key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA:omnifob</AssumedRoleId><Arn>arn:aws:sts::333333333333:assumed-role/Deploy/omnifob</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>"#
        ))
}

/// A portal signed in and synced: `acme/dev/Admin` and `acme/prod/Admin`.
async fn synced_portal(name: &str) -> (Fob, MockServer) {
    let server = MockServer::start().await;
    let fob = Fob::new(name).with_server(&server);
    fob.write_config(&portal_config("acme"));
    fob.sign_in("acme");
    mount_portal(
        &server,
        &[("111111111111", "Dev"), ("222222222222", "Prod")],
    )
    .await;
    mount_role_credentials(&server).await;
    fob.ok(&["sync"]);
    (fob, server)
}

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

#[test]
fn bad_integration_names_are_refused_and_fob_rename_moves_integrations() {
    let fob = Fob::new("rename");
    fob.write_config(&portal_config("\"my portal\""));
    let stderr = fob.fails(&["status"]);
    assert!(stderr.contains("integration name 'my portal'"), "{stderr}");

    fob.write_config(&format!(
        "{}\n[agent]\nprofiles = [\"portal/dev/*\", \"other/*/*\"]\n",
        portal_config("portal")
    ));
    fob.sign_in("portal");
    let stderr = fob.fails(&["rename", "portal", "bad name"]);
    assert!(stderr.contains("'bad name'"), "{stderr}");

    let (_, stderr) = fob.ok(&["rename", "portal", "acme"]);
    assert!(
        stderr.contains("renamed 'portal' to 'acme' (kept the sign-in)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("renamed 'portal/...' references in")
            && stderr.contains("[agent] profiles"),
        "{stderr}"
    );
    assert!(fob.secret("aws-sso/acme/token").exists());
    assert!(!fob.secret("aws-sso/portal/token").exists());
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    assert!(config.contains("[integrations.acme]"), "{config}");
    assert!(
        config.contains(r#"profiles = ["acme/dev/*", "other/*/*"]"#),
        "{config}"
    );
    let (stdout, _) = fob.ok(&["status"]);
    assert!(
        stdout.contains("signed in until 2100-01-01 00:00 UTC"),
        "{stdout}"
    );
}

/// Identity Center answers a device-flow sign-in at once: it registers
/// `client-1`, and the token comes back on the first poll.
async fn mount_device_sign_in(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/client/register"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clientId": "client-1",
            "clientSecret": "client-secret-1",
            "clientIdIssuedAt": 1_700_000_000,
            "clientSecretExpiresAt": 4_102_444_800i64,
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device_authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "deviceCode": "device-1",
            "userCode": "ABCD-EFGH",
            "verificationUri": "https://device.example/",
            "verificationUriComplete": "https://device.example/?code=ABCD-EFGH",
            "expiresIn": 600,
            "interval": 1,
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "access-1",
            "tokenType": "Bearer",
            "expiresIn": 3600,
            "refreshToken": "refresh-1",
        })))
        .mount(server)
        .await;
}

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

#[tokio::test(flavor = "multi_thread")]
async fn excluded_profiles_are_kept_from_agents_and_a_way_around_is_named() {
    let server = MockServer::start().await;
    let fob = Fob::new("exclude").with_server(&server);
    let base = format!(
        "{}[integrations.acme.chained.root]\nvia_role = \"Admin\"\n\n\
         [integrations.acme.cross_partition.gov-audit]\n\
         via_account_id = \"111111111111\"\nvia_role = \"Admin\"\n\
         role_arn = \"arn:aws-us-gov:iam::222222222222:role/GovAudit\"\n\
         audience = \"omnifob\"\nregion = \"us-gov-west-1\"\n\n\
         [agent]\nexclude_profiles = [\"acme/*/root\", \"acme/gov-audit/*\"]\n",
        portal_config("acme")
    );
    fob.write_config(&base);
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    fob.ok(&["sync"]);

    // Agents see the kept profiles marked, are refused them, and are not
    // told which open profile can walk around the exclusion.
    let output = fob.run_as_agent(&["list", "--json"]);
    assert!(output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let open = |id: &str| {
        body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap()["open_to_agents"]
            .clone()
    };
    assert_eq!(open("acme/dev/root"), json!(false), "{body}");
    assert_eq!(open("acme/gov-audit/GovAudit"), json!(false), "{body}");
    assert_eq!(open("acme/dev/Admin"), json!(true), "{body}");
    let agent_warnings = body["warnings"].to_string();
    assert!(!agent_warnings.contains("may assume"), "{agent_warnings}");
    assert!(!agent_warnings.contains("may reach"), "{agent_warnings}");
    let error = error_line(&fob.run_as_agent(&["exec", "acme/dev/root", "--", "true"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");

    // For people, `fob list` names the open source profile and the STS action
    // to deny for each kind of excluded role.
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let warnings = body["warnings"].to_string();
    assert!(
        warnings.contains("acme/dev/Admin is open to agents and may assume acme/dev/root")
            && warnings.contains("sts:AssumeRole*"),
        "{warnings}"
    );
    assert!(
        warnings.contains("acme/dev/Admin is open to agents and may reach acme/gov-audit/GovAudit")
            && warnings.contains("sts:GetWebIdentityToken"),
        "{warnings}"
    );

    // A scope-down policy for the source answers both warnings.
    fob.write_config(&format!(
        "{base}[[agent.aws_policies]]\nprofiles = [\"acme/*/Admin\"]\n\
         policy = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"NotAction\":[\"sts:AssumeRole*\",\"sts:GetWebIdentityToken\"],\"Resource\":\"*\"}}]}}'\n"
    ));
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let warnings = body["warnings"].to_string();
    assert!(!warnings.contains("may assume"), "{warnings}");
    assert!(!warnings.contains("may reach"), "{warnings}");
}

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

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_gets_no_credentials_printed() {
    let (fob, _server) = synced_portal("agent-print").await;
    for args in [
        &["creds", "acme/prod/Admin"][..],
        &["env", "acme/prod/Admin", "--shell", "bash"],
    ] {
        let output = fob.run_as_agent(args);
        let (stdout, stderr) = texts(&output);
        assert!(!output.status.success(), "{args:?}: {stdout}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            stderr.contains("not printing credentials into an agent's output; run the command as `fob exec acme/prod/Admin -- <command>`"),
            "{stderr}"
        );
    }
    let output = fob.run_as_agent(&["console", "acme/prod/Admin", "--print"]);
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success() && stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("not printing the console sign-in URL"),
        "{stderr}"
    );
    // credential_process hands the output to the SDK, not to the agent.
    let args = ["creds", "acme/prod/Admin", "--format", "credential-process"];
    let output = fob.run_as_agent(&args);
    assert!(output.status.success(), "{:?}", texts(&output));
    assert_eq!(texts(&output).0, fob.ok(&args).0);
    // OMNIFOB_AGENT=0 turns the detection off.
    let output = fob
        .command(&["creds", "acme/prod/Admin"])
        .env("CLAUDECODE", "1")
        .env("OMNIFOB_AGENT", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", texts(&output));
    let stderr = texts(&fob.run_as_agent(&["use", "acme/prod/Admin"])).1;
    assert!(stderr.contains("starts in a new shell"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_names_profiles_in_full_and_within_its_allowlist() {
    let (fob, _server) = synced_portal("agent-select").await;
    let creds = |query: &str| fob.run_as_agent(&["creds", query, "--format", "credential-process"]);
    // A query that a person may use picks one profile; an agent must be exact.
    fob.ok(&["creds", "prod", "--format", "credential-process"]);
    let stderr = texts(&creds("prod")).1;
    assert!(
        stderr
            .contains("name the profile by its full id: 'prod' matches 1 profile: acme/prod/Admin"),
        "{stderr}"
    );
    let stderr = texts(&fob.run_as_agent(&["exec", "--", "true"])).1;
    assert!(stderr.contains("name a profile by its full id"), "{stderr}");
    assert!(creds("acme/prod/Admin").status.success());

    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    assert!(creds("acme/dev/Admin").status.success());
    let output = creds("acme/prod/Admin");
    assert!(!output.status.success());
    assert!(
        texts(&output)
            .1
            .contains("acme/prod/Admin is not open to agents"),
        "{:?}",
        texts(&output)
    );
    // People are not limited by it.
    fob.ok(&["creds", "acme/prod/Admin", "--format", "credential-process"]);
}

/// The `fob-error:` line that ends stderr under an agent, as JSON.
fn error_line(output: &Output) -> Value {
    let (_, stderr) = texts(output);
    let last = stderr.lines().last().unwrap_or_default();
    let json = last
        .strip_prefix("fob-error: ")
        .unwrap_or_else(|| panic!("no fob-error line: {stderr}"));
    serde_json::from_str(json).unwrap()
}

/// Under an agent, or with `OMNIFOB_ERROR_FORMAT=json`, a failure ends with
/// a line programs read: its code and the values to act on, so the agent
/// does not depend on the wording.
#[tokio::test(flavor = "multi_thread")]
async fn failures_carry_a_code_for_agents_and_scripts() {
    let (fob, _server) = synced_portal("error-codes").await;
    let output = fob.run_as_agent(&["exec", "prod", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let error = error_line(&output);
    assert_eq!(error["code"], "profile_ambiguous", "{error}");
    assert_eq!(error["query"], "prod", "{error}");
    assert_eq!(error["candidates"], json!(["acme/prod/Admin"]), "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("name the profile by its full id"),
        "{error}"
    );

    let error = error_line(&fob.run_as_agent(&["exec", "nothing-like-it", "--", "true"]));
    assert_eq!(error["code"], "profile_not_found", "{error}");
    let error = error_line(&fob.run_as_agent(&["creds", "acme/prod/Admin"]));
    assert_eq!(error["code"], "use_exec", "{error}");
    assert_eq!(
        error["run"], "fob exec acme/prod/Admin -- <command>",
        "{error}"
    );
    let error = error_line(&fob.run_as_agent(&["login", "nope"]));
    assert_eq!(error["code"], "integration_not_found", "{error}");
    assert_eq!(error["configured"], json!(["acme"]), "{error}");
    let missing = fob.root.join("missing.toml");
    let error = error_line(&fob.run_as_agent(&["--config", missing.to_str().unwrap(), "list"]));
    assert_eq!(error["code"], "config_invalid", "{error}");
    let error = error_line(&fob.run_as_agent(&["console", "acme/prod/Admin", "--print"]));
    assert_eq!(error["code"], "use_exec", "{error}");
    assert_eq!(error["run"], "fob console acme/prod/Admin", "{error}");
    // A marker turned off is no agent: no line for programs.
    let output = fob
        .command(&["exec", "nothing-like-it", "--", "true"])
        .env("CLAUDECODE", "0")
        .output()
        .unwrap();
    let (_, stderr) = texts(&output);
    assert!(!stderr.contains("fob-error"), "{stderr}");

    // People see the message alone, unless they ask for the line.
    let stderr = fob.fails(&["exec", "nothing-like-it", "--", "true"]);
    assert!(!stderr.contains("fob-error"), "{stderr}");
    let output = fob
        .command(&["exec", "nothing-like-it", "--", "true"])
        .env("OMNIFOB_ERROR_FORMAT", "json")
        .output()
        .unwrap();
    assert_eq!(error_line(&output)["code"], "profile_not_found");

    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    let error = error_line(&fob.run_as_agent(&["exec", "acme/prod/Admin", "--", "true"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");
    assert_eq!(error["profile"], "acme/prod/Admin", "{error}");

    fob.write_config(&portal_config("acme"));
    std::fs::remove_file(fob.secret("aws-sso/acme/token")).unwrap();
    let error = error_line(&fob.run_as_agent(&["exec", "acme/dev/Admin", "--", "true"]));
    assert_eq!(error["code"], "login_required", "{error}");
    assert_eq!(error["integration"], "acme", "{error}");
    assert_eq!(error["run"], "fob login acme", "{error}");
    // Identity Center signs in in two steps, which an agent can start.
    assert_eq!(error["two_step"], true, "{error}");
    assert_eq!(error["start"], "fob login acme --start --json", "{error}");
    assert_eq!(error["wait"], "fob login acme --wait", "{error}");
    let check_out = fob.run(&["check", "--json"]);
    assert_eq!(check_out.status.code(), Some(3));
    let (stdout, _) = texts(&check_out);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let rows = &body["results"];
    assert_eq!(rows[0]["code"], "login_required", "{body}");
    assert_eq!(rows[0]["two_step"], true, "{body}");
    // Non-exec commands requiring login exit with status 3.
    let creds_out = fob.run(&["creds", "acme/dev/Admin"]);
    assert_eq!(creds_out.status.code(), Some(3));
    // A token only the user can paste cannot.
    let mut config = portal_config("acme");
    config.push_str("\n[integrations.tok]\ntype = \"token\"\npreset = \"hetzner\"\n");
    fob.write_config(&config);
    let tok_check = fob.run(&["check", "--integration", "tok", "--json"]);
    assert_eq!(tok_check.status.code(), Some(3));
    let (stdout, _) = texts(&tok_check);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let rows = &body["results"];
    assert_eq!(rows[0]["code"], "login_required", "{body}");
    assert_eq!(rows[0]["two_step"], false, "{body}");
    assert!(rows[0].get("start").is_none(), "{body}");

    fob.write_config("[integrations.acme\nbroken");
    let error = error_line(&fob.run_as_agent(&["list"]));
    assert_eq!(error["code"], "config_invalid", "{error}");
    assert!(
        error["path"].as_str().unwrap().ends_with("config.toml"),
        "{error}"
    );
}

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
async fn config_check_validates_offline_and_sync_dry_run_previews_changes() {
    let server = MockServer::start().await;
    let fob = Fob::new("dry-run").with_server(&server);
    let initial = format!(
        "{}\n\
         [integrations.acme.chained.dev_ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         accounts = [\"111111111111\"]\n\
         \n\
         [integrations.acme.chained.prod_ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         accounts = [\"222222222222\"]\n\
         \n\
         [integrations.tok]\n\
         type = \"token\"\n\
         preset = \"hetzner\"\n",
        portal_config("acme")
    );
    fob.write_config(&initial);
    fob.sign_in("acme");
    mount_portal(
        &server,
        &[("111111111111", "Dev"), ("222222222222", "Prod")],
    )
    .await;
    fob.ok(&["sync"]);
    // Drop the mock server: every command below must stay strictly offline.
    drop(server);

    // Valid config passes `fob config check` (text and `--json`).
    let (stdout, _) = fob.ok(&["config", "check"]);
    assert!(stdout.contains("ok   "), "{stdout}");
    assert!(stdout.contains("2 integrations"), "{stdout}");
    // The config has no `#:schema` line, so the text output suggests one;
    // the JSON stays as it was.
    assert!(
        stdout.contains(&format!(
            "hint no `#:schema` line: add `{}`",
            omnifob_core::config::SCHEMA_LINE
        )),
        "{stdout}"
    );
    let (stdout, _) = fob.ok(&["config", "check", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["integrations"], 2, "{body}");

    // Fold the two `chained` rules into one, add a new rule, and drop `tok`.
    let rewritten = format!(
        "{}\n\
         [integrations.acme.chained.ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         \n\
         [integrations.acme.chained.deploy]\n\
         via_role = \"Admin\"\n\
         role_name = \"Deploy\"\n\
         accounts = [\"222222222222\"]\n",
        portal_config("acme")
    );
    fob.write_config(&rewritten);
    let cache_path = fob.root.join("state").join("omnifob").join("profiles.json");
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();

    // `fob sync --dry-run` evaluates offline and marks unchanged, changed,
    // added and removed profiles without writing `profiles.json`.
    let (stdout, stderr) = fob.ok(&["sync", "--dry-run"]);
    assert!(stdout.contains("  acme/dev/Admin\n"), "{stdout}");
    assert!(stdout.contains("  acme/prod/Admin\n"), "{stdout}");
    assert!(stdout.contains("~ acme/dev/ReadOnly\n"), "{stdout}");
    assert!(stdout.contains("~ acme/prod/ReadOnly\n"), "{stdout}");
    assert!(stdout.contains("+ acme/prod/Deploy\n"), "{stdout}");
    assert!(stdout.contains("- tok/default/hetzner\n"), "{stdout}");
    assert!(
        stderr.contains("2 unchanged, 1 added, 1 removed, 2 changed"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

    // `--json` reports the proposed profiles and structured change list.
    let (stdout, _) = fob.ok(&["sync", "--dry-run", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["dry_run"], true, "{body}");
    let changes = body["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 4, "{body}");
    assert!(
        changes
            .iter()
            .any(|c| c["status"] == "added" && c["id"] == "acme/prod/Deploy"),
        "{body}"
    );
    assert!(
        changes
            .iter()
            .any(|c| c["status"] == "removed" && c["id"] == "tok/default/hetzner"),
        "{body}"
    );
    assert!(
        changes.iter().any(|c| {
            c["status"] == "changed"
                && c["id"] == "acme/dev/ReadOnly"
                && c["before"]["label"] == "dev_ro"
                && c["after"]["label"] == "ro"
        }),
        "{body}"
    );
    assert!(body["warnings"].is_array(), "{body}");

    // Invalid config fails `fob config check` with the standard error shape.
    let mut bad_ref = rewritten.clone();
    bad_ref.push_str("\n[directories]\n\"~/work\" = \"missing/prod/Admin\"\n");
    fob.write_config(&bad_ref);
    let output = fob.run_as_agent(&["config", "check"]);
    assert!(!output.status.success());
    let err = error_line(&output);
    assert_eq!(err["code"], "config_invalid", "{err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap()
            .contains("names integration 'missing'"),
        "{err}"
    );
    let output = fob.run(&["config", "check", "--json"]);
    assert!(!output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["code"], "config_invalid", "{body}");
    assert!(
        body["path"].as_str().unwrap().ends_with("config.toml"),
        "{body}"
    );

    // Missing `--config` file also fails `fob config check --json`.
    let missing = fob.root.join("no-such-config.toml");
    let output = fob.run(&[
        "--config",
        missing.to_str().unwrap(),
        "config",
        "check",
        "--json",
    ]);
    assert!(!output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["code"], "config_invalid", "{body}");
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

/// Not a test of its own: `fob exec` runs this test binary with
/// `--ignored --exact` and `OMNIFOB_E2E_CHILD` set, as a child that works on
/// every platform, and it prints the variables `OMNIFOB_E2E_CHILD_VARS` names.
#[test]
#[ignore = "run by exec_child"]
fn child_prints_its_environment() {
    if std::env::var_os("OMNIFOB_E2E_CHILD").is_none() {
        return;
    }
    let names = std::env::var("OMNIFOB_E2E_CHILD_VARS").unwrap_or_default();
    for name in names.split(',') {
        match std::env::var(name) {
            Ok(value) => println!("child: {name}={value}"),
            Err(_) => println!("child: {name} unset"),
        }
    }
}

/// Runs `fob exec <profile> -- <this test binary>` with `env` added to
/// fob's environment; returns what the child printed of `names`.
fn exec_child(fob: &Fob, profile: &str, env: &[(&str, &str)], names: &[&str]) -> Vec<String> {
    let me = std::env::current_exe().unwrap();
    let mut cmd = fob.command(&[
        "exec",
        profile,
        "--",
        me.to_str().unwrap(),
        "child_prints_its_environment",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    cmd.env("OMNIFOB_E2E_CHILD", "1")
        .env("OMNIFOB_E2E_CHILD_VARS", names.join(","));
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    stdout
        .lines()
        .filter_map(|l| l.split_once("child: ").map(|(_, v)| v.to_string()))
        .collect()
}

#[test]
#[ignore = "run by exec_serves_aws_credentials_from_a_loopback_endpoint"]
fn child_fetches_container_credentials() {
    use std::io::{Read, Write};
    let Ok(uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI") else {
        return;
    };
    let token = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN").unwrap();
    println!(
        "child: AWS_ACCESS_KEY_ID {}",
        if std::env::var_os("AWS_ACCESS_KEY_ID").is_some() {
            "set"
        } else {
            "unset"
        }
    );
    let addr = uri
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix('/'))
        .unwrap()
        .to_string();
    println!("child: loopback {}", addr.starts_with("127.0.0.1:"));
    let get = |authorization: &str| {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {authorization}\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        reply
    };
    let refused = get("guess");
    println!("child: wrong token {}", refused.lines().next().unwrap());
    let reply = get(&token);
    println!("child: right token {}", reply.lines().next().unwrap());
    let body: serde_json::Value =
        serde_json::from_str(reply.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    println!(
        "child: AccessKeyId {}",
        body["AccessKeyId"].as_str().unwrap()
    );
    println!("child: AccountId {}", body["AccountId"].as_str().unwrap());
    // botocore takes no answer without one.
    println!("child: Expiration {}", body["Expiration"].is_string());
}

/// Sends one HTTP/1.1 request to a loopback `http://` URL; returns the
/// status line and the body.
fn http(url: &str, method: &str, headers: &[(&str, &str)], body: &str) -> (String, String) {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://").unwrap();
    let (addr, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        if path.is_empty() { "/" } else { path },
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    s.write_all(request.as_bytes()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap_or((&reply, ""));
    (head.lines().next().unwrap().to_string(), body.to_string())
}

/// Run by `fob exec` as the command: asks the Azure managed identity
/// endpoint and the Google ADC token endpoint fob runs for it, and reads
/// gcloud's token file, printing what each answered.
#[test]
#[ignore = "run by fob exec in other tests"]
fn child_fetches_its_token_endpoints() {
    if let Ok(endpoint) = std::env::var("IDENTITY_ENDPOINT") {
        let secret = std::env::var("IDENTITY_HEADER").unwrap();
        let url = format!(
            "{endpoint}?resource=https%3A%2F%2Fmanagement.azure.com%2F&api-version=2019-08-01"
        );
        let (status, _) = http(&url, "GET", &[("X-IDENTITY-HEADER", "guess")], "");
        println!("child: azure wrong secret {status}");
        let (status, body) = http(&url, "GET", &[("X-IDENTITY-HEADER", &secret)], "");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        println!(
            "child: azure {status} {}",
            body["access_token"].as_str().unwrap()
        );
    }
    if let Ok(file) = std::env::var("GOOGLE_APPLICATION_CREDENTIALS") {
        let adc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let url = adc["token_url"].as_str().unwrap();
        let form = |refresh: &str| format!("grant_type=refresh_token&refresh_token={refresh}");
        let content_type = [("Content-Type", "application/x-www-form-urlencoded")];
        let (status, _) = http(url, "POST", &content_type, &form("guess"));
        println!("child: google wrong secret {status}");
        let secret = adc["refresh_token"].as_str().unwrap();
        let (status, body) = http(url, "POST", &content_type, &form(secret));
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        println!(
            "child: google {status} {}",
            body["access_token"].as_str().unwrap()
        );
    }
    if let Ok(file) = std::env::var("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE") {
        println!(
            "child: token file {} (variable {})",
            std::fs::read_to_string(file).unwrap().trim(),
            if std::env::var_os("CLOUDSDK_AUTH_ACCESS_TOKEN").is_some() {
                "set"
            } else {
                "unset"
            }
        );
    }
}

/// What `child_fetches_its_token_endpoints` printed, run by `fob exec
/// <profile> <flags>`.
fn exec_endpoint_child(fob: &Fob, profile: &str, flags: &[&str]) -> Vec<String> {
    let me = std::env::current_exe().unwrap();
    let mut args = vec!["exec", profile];
    args.extend_from_slice(flags);
    args.extend_from_slice(&[
        "--",
        me.to_str().unwrap(),
        "child_fetches_its_token_endpoints",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    let (stdout, _) = fob.ok(&args);
    stdout
        .lines()
        .filter_map(|l| l.split_once("child: ").map(|(_, v)| v.to_string()))
        .collect()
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

/// Under `[agent] max_ttl`, an Identity Center role's session, whose length
/// the permission set sets, reaches an agent's command shortened with
/// `GetScopedCredentials`: in the variables, and from the `--server`
/// endpoint the SDKs renew from.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_gets_shortened_sessions_from_the_endpoint_too() {
    let (fob, server) = synced_portal("agent-max-ttl").await;
    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nmax_ttl = \"30m\"\n");
    fob.write_config(&config);
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .and(body_string_contains("DurationSeconds=1800"))
        .respond_with(sts(
            "GetScopedCredentials",
            "<Credentials><AccessKeyId>ASIASCOPED</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials>",
        ))
        // Once for each command: the endpoint starts with what it has.
        .expect(2)
        .mount(&server)
        .await;
    let printed = exec_child(
        &fob,
        "acme/dev/Admin",
        &[("CLAUDECODE", "1")],
        &["AWS_ACCESS_KEY_ID"],
    );
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIASCOPED"]);
    let me = std::env::current_exe().unwrap();
    let output = fob.run_as_agent(&[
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
    ]);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("child: AccessKeyId ASIASCOPED"), "{stdout}");
    // A person's commands get the session as it is.
    let printed = exec_child(&fob, "acme/dev/Admin", &[], &["AWS_ACCESS_KEY_ID"]);
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIA111111111111"]);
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

/// A handout's entry has the expiry of what was handed over: an EKS token
/// ends long before the session that signed it.
#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_has_the_expiry_of_what_was_handed_over() {
    let (fob, _server) = synced_portal("audit-eks").await;
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    fob.write_config(&format!("[audit]\nenabled = true\n\n{config}"));
    let args = [
        "creds",
        "acme/dev/Admin",
        "--format",
        "k8s-exec",
        "--cluster",
        "dev",
    ];
    let (stdout, _) = fob.ok(&args);
    let response: Value = serde_json::from_str(&stdout).unwrap();
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    let entry: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(entry["event"], "handed", "{entry}");
    assert_eq!(entry["via"], "k8s-exec", "{entry}");
    let (logged, delivered) = (
        entry["expires_at"].as_str().unwrap(),
        response["status"]["expirationTimestamp"].as_str().unwrap(),
    );
    // kubectl's format has whole seconds.
    let apart =
        logged.parse::<jiff::Timestamp>().unwrap() - delivered.parse::<jiff::Timestamp>().unwrap();
    assert!(apart.as_secs().abs() < 1, "{logged} vs {delivered}");
}

/// Credentials that cannot be put in the format asked for are not handed
/// over, so nothing is recorded; a profile that can never be AWS is refused
/// before anything is fetched.
#[cfg(unix)]
#[test]
fn a_failed_conversion_records_no_handout() {
    let fob = Fob::new("audit-conversion");
    fob.write_config(
        r#"[audit]
enabled = true

[integrations.a]
type = "command"
command = ["printf", "%s", '{"env":{"A_SYNTHETIC":"dummy"}}']
"#,
    );
    let output = fob.run(&[
        "creds",
        "a/default/printf",
        "--format",
        "credential-process",
    ]);
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success() && stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("is not an AWS profile"), "{stderr}");
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl"));
    assert!(log.unwrap_or_default().is_empty());
}

/// The audit log records what was handed out, under an agent too, and
/// never a secret.
#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_records_handouts_without_secrets() {
    let (fob, _server) = synced_portal("audit").await;
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    std::fs::write(
        fob.config_file(),
        format!("[audit]\nenabled = true\n\n{config}"),
    )
    .unwrap();
    fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let output = fob.run_as_agent(&["exec", "acme/dev/Admin", "--", "fob-e2e-no-such-command"]);
    assert_eq!(output.status.code(), Some(127));
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    assert!(
        !log.contains("role-session") && !log.contains("ASIA"),
        "{log}"
    );
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{log}");
    assert_eq!(lines[0]["command"], "creds");
    assert_eq!(lines[0]["event"], "handed");
    assert_eq!(lines[0]["via"], "credential-process");
    assert_eq!(lines[0]["profile"], "acme/dev/Admin");
    assert!(lines[0].get("agent").is_none());
    // A command that did not start says so after its launch.
    assert_eq!(lines[1]["command"], "exec");
    assert_eq!(lines[1]["event"], "launch");
    assert_eq!(lines[1]["agent"], "CLAUDECODE");
    assert_eq!(lines[1]["expires_at"], "2100-01-01T00:00:00Z");
    assert_eq!(lines[2]["event"], "launch-failed");
    assert_eq!(lines[2]["via"], lines[1]["via"]);

    // A flag that does not fit the profile fails before anything is handed
    // out, and `--server` is one entry naming the endpoint alone.
    let output = fob.run(&["exec", "acme/dev/Admin", "--token-file", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    fob.ok(&["exec", "acme/dev/Admin", "--server", "--", "true"]);
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4, "{log}");
    assert_eq!(lines[3]["event"], "launch");
    assert_eq!(lines[3]["via"], "aws-container");

    // A file that may not be run fails to start the same way.
    #[cfg(unix)]
    {
        let script = fob.root.join("not-executable");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        let output = fob.run(&["exec", "acme/dev/Admin", "--", script.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(126));
        let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
        let events: Vec<String> = log
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["event"].to_string())
            .collect();
        assert_eq!(events[4..], ["\"launch\"", "\"launch-failed\""], "{log}");
        std::fs::remove_file(script).unwrap();
    }

    // A clipboard that refused handed nothing out.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = fob.root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for tool in ["pbcopy", "wl-copy", "xclip", "xsel"] {
            let path = bin.join(tool);
            std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = fob
            .command(&["console", "acme/dev/Admin", "--copy"])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_TTY")
            .env_remove("SSH_CLIENT")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 6, "{log}");
    }

    // A log that cannot be written is reported, and the command goes on.
    let log = fob.root.join("state/omnifob/audit.jsonl");
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    let output = fob.run(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("could not write the audit log"), "{stderr}");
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

#[tokio::test(flavor = "multi_thread")]
async fn export_writes_the_aws_config_atomically_and_rename_warns_about_it() {
    let (fob, _server) = synced_portal("export").await;
    let original = "[profile mine]\nregion = us-east-1\n";
    std::fs::write(fob.aws_config(), original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fob.aws_config(), std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    let (stdout, _) = fob.ok(&["export", "aws-config"]);
    assert!(
        stdout.contains(
            "[profile fob-acme-dev-Admin]\ncredential_process = fob creds acme/dev/Admin --format credential-process\nregion = eu-central-1\n"
        ),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(fob.aws_config()).unwrap(),
        original,
        "printed, not written"
    );

    let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("wrote 2 profile(s)"), "{stderr}");
    let written = std::fs::read_to_string(fob.aws_config()).unwrap();
    assert_eq!(written, format!("{original}\n{stdout}"));
    // The previous file is backed up, and no temporary file is left.
    assert_eq!(
        entries(&fob.root.join("aws")),
        ["config", "config.omnifob-backup"]
    );
    assert_eq!(
        std::fs::read_to_string(fob.root.join("aws").join("config.omnifob-backup")).unwrap(),
        original
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["config", "config.omnifob-backup"] {
            let mode = std::fs::metadata(fob.root.join("aws").join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o640, "{file}");
        }
    }
    let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("is up to date"), "{stderr}");

    let (_, stderr) = fob.ok(&["rename", "acme", "corp"]);
    assert!(stderr.contains("profiles are now corp/..."), "{stderr}");
    assert!(stderr.contains("still has profiles for 'acme'"), "{stderr}");
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["corp/dev/Admin", "corp/prod/Admin"]);
    fob.ok(&["export", "aws-config", "--write"]);
    let exported = std::fs::read_to_string(fob.aws_config()).unwrap();
    assert!(exported.contains("creds corp/dev/Admin") && !exported.contains("acme/"));
    let (_, stderr) = fob.ok(&["rename", "corp", "acme"]);
    assert!(stderr.contains("still has profiles for 'corp'"), "{stderr}");
}

/// `fob export aws-config` refuses a prefix the AWS config cannot hold and
/// a block whose end marker is gone, writes no empty block, and names the
/// config given with `--config` in each line.
#[tokio::test(flavor = "multi_thread")]
async fn export_checks_its_prefix_and_the_existing_block() {
    let (fob, _server) = synced_portal("export-checks").await;
    let stderr = fob.fails(&["export", "aws-config", "--prefix", "my fob "]);
    assert!(stderr.contains("--prefix"), "{stderr}");
    std::fs::create_dir_all(fob.root.join("aws")).unwrap();
    let orphaned = format!("{}\n[profile x]\n", omnifob_core::import::AWS_BLOCK_BEGIN);
    std::fs::write(fob.aws_config(), &orphaned).unwrap();
    let stderr = fob.fails(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("# END omnifob"), "{stderr}");
    assert_eq!(std::fs::read_to_string(fob.aws_config()).unwrap(), orphaned);
    #[cfg(unix)]
    {
        let config = fob.config_file();
        let (stdout, _) = fob.ok(&["--config", config.to_str().unwrap(), "export", "aws-config"]);
        assert!(
            stdout.contains(&format!(
                "credential_process = fob --config {} creds acme/dev/Admin",
                config.display()
            )),
            "{stdout}"
        );
    }
}

#[test]
fn export_gives_console_sign_in_profiles_their_region() {
    let fob = Fob::new("export-login");
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\nregion = \"eu-central-1\"\n",
    );
    std::fs::create_dir_all(fob.keyring()).unwrap();
    let session = json!({
        "login_session": "arn:aws:iam::123456789012:user/alice",
        "account_id": "123456789012",
        "client_id": "arn:aws:signin:::devtools/same-device",
        "region": "eu-west-1",
        "refresh_token": "refresh-1",
        "dpop_key": "",
        "access_key_id": "ASIAX",
        "secret_access_key": "secret",
        "session_token": "session",
        "expires_at": "2100-01-01T00:00:00Z",
        "issued_at": "2026-01-01T00:00:00Z",
    });
    std::fs::write(fob.secret("aws-login/console/session"), session.to_string()).unwrap();
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["export", "aws-config"]);
    assert!(
        stdout.contains(
            "credential_process = fob creds console/123456789012/alice --format credential-process\nregion = eu-central-1\n"
        ),
        "{stdout}"
    );
}

/// Not a test of its own: `an_integration_opens_in_its_browser` names this test binary
/// as a browser, run with `--ignored --exact` and the URL as its last
/// argument, which it writes to `OMNIFOB_E2E_BROWSER_OUT`.
#[test]
#[ignore = "run by an_integration_opens_in_its_browser"]
fn browser_child_records_its_url() {
    let Some(out) = std::env::var_os("OMNIFOB_E2E_BROWSER_OUT") else {
        return;
    };
    // Whether it is there, never what it is.
    let passphrase = std::env::var_os("OMNIFOB_VAULT_PASSPHRASE").is_some();
    let url = std::env::args().next_back().unwrap();
    std::fs::write(out, format!("{url} passphrase={passphrase}")).unwrap();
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

/// A broken config.toml or profiles.json must not break the shell's
/// start-up (`fob activate`) or `fob unuse`, and `fob sync` rewrites a
/// corrupt profiles.json.
#[tokio::test(flavor = "multi_thread")]
async fn shell_commands_work_with_a_broken_config() {
    let (fob, _server) = synced_portal("broken").await;
    let profiles = fob.root.join("state").join("omnifob").join("profiles.json");
    std::fs::write(&profiles, "{ not json").unwrap();
    // Status reports, and sync starts over from no profiles.
    let (stdout, stderr) = fob.ok(&["status"]);
    assert!(
        stderr.contains("ignoring the discovered profiles"),
        "{stderr}"
    );
    assert!(stdout.contains("0 profiles"), "{stdout}");
    fob.fails(&["list"]);
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);

    std::fs::write(&profiles, "{ not json").unwrap();
    fob.write_config("[integrations.acme\nbroken");
    let (stdout, _) = fob.ok(&["activate", "bash"]);
    assert!(stdout.contains("fob()"), "{stdout}");
    let output = fob
        .command(&["env", "--shell", "bash", "--unset"])
        .env("OMNIFOB_VARS", "AWS_REGION")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("unset AWS_REGION\n"), "{stdout}");
    let stderr = fob.fails(&["use", "acme/prod/Admin"]);
    assert!(stderr.contains("needs the shell integration"), "{stderr}");
    // Commands that need the config still say what is wrong with it.
    let stderr = fob.fails(&["list"]);
    assert!(stderr.contains("parsing"), "{stderr}");
}

/// `--config` stands in for `OMNIFOB_CONFIG`.
#[tokio::test(flavor = "multi_thread")]
async fn the_config_flag_names_the_config_file() {
    let (fob, _server) = synced_portal("config-flag").await;
    let elsewhere = fob.root.join("elsewhere.toml");
    std::fs::rename(fob.config_file(), &elsewhere).unwrap();
    let (stdout, _) = fob.ok(&["status"]);
    assert!(stdout.contains("No integrations configured"), "{stdout}");
    let (stdout, _) = fob.ok(&["status", "--config", elsewhere.to_str().unwrap()]);
    assert!(stdout.starts_with("Secrets: "), "{stdout}");
    assert!(
        stdout.contains("acme  aws-sso  signed in until 2100-01-01"),
        "{stdout}"
    );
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

/// A copy of the agent skill from another release is pointed out, once
/// however many skill folders link to it: by `fob status`, and to agents
/// by `fob list`, the first command the skill has them run.
#[tokio::test(flavor = "multi_thread")]
async fn an_out_of_date_agent_skill_is_pointed_out() {
    let (fob, _server) = synced_portal("skill").await;
    let skill = |dir: &str, version: &str| {
        let dir = fob.home().join(dir).join("omnifob");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: omnifob\nmetadata:\n  fob-version: \"{version}\"\n---\n"),
        )
        .unwrap();
    };
    skill(".claude/skills", env!("CARGO_PKG_VERSION"));
    let (stdout, _) = fob.ok(&["status"]);
    assert!(!stdout.contains("Note:"), "{stdout}");
    skill(".agents/skills", "0.0.1");
    let (stdout, _) = fob.ok(&["status"]);
    let notes: Vec<&str> = stdout.lines().filter(|l| l.starts_with("Note:")).collect();
    assert_eq!(notes.len(), 1, "{stdout}");
    assert!(notes[0].contains("describes fob 0.0.1"), "{stdout}");
    assert!(notes[0].contains("original source"), "{stdout}");
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    let current: Vec<bool> = value["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["current"].as_bool().unwrap())
        .collect();
    assert_eq!(current, [false, true], "{value}");

    let (_, stderr) = fob.ok(&["list"]);
    assert!(!stderr.contains("describes fob"), "{stderr}");
    let output = fob.run_as_agent(&["list"]);
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("describes fob 0.0.1"), "{stderr}");
    assert!(stderr.contains("original source"), "{stderr}");
    assert!(!stderr.contains("npx skills"), "{stderr}");
}

/// A path given with `--config` has to exist, and `fob exec` fails with 125
/// when the config does not load, as for its other failures.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_or_broken_config_is_an_error() {
    let (fob, _server) = synced_portal("config-missing").await;
    let missing = fob.root.join("missing.toml");
    let stderr = fob.fails(&["status", "--config", missing.to_str().unwrap()]);
    assert!(stderr.contains("does not exist"), "{stderr}");
    let output = fob.run(&[
        "--config",
        missing.to_str().unwrap(),
        "exec",
        "acme/prod/Admin",
        "--",
        "true",
    ]);
    assert_eq!(output.status.code(), Some(125));

    fob.write_config("[integrations.acme\nbroken");
    let output = fob.run(&["exec", "acme/prod/Admin", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("parsing"), "{stderr}");
}

/// The shell wrapper recognises `use` and `unuse` after `--config`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_shell_wrapper_sees_use_after_the_config_flag() {
    let (fob, _server) = synced_portal("wrapper-config").await;
    let elsewhere = fob.root.join("elsewhere.toml");
    std::fs::rename(fob.config_file(), &elsewhere).unwrap();
    let bin_dir = Path::new(FOB).parent().unwrap();
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let base = fob.command(&[]);
    let mut bash = Command::new("bash");
    for (name, value) in base.get_envs() {
        match value {
            Some(value) => bash.env(name, value),
            None => bash.env_remove(name),
        };
    }
    let script = r#"eval "$(fob activate bash)"
fob --config "$1" use acme/prod/Admin || exit 1
echo "profile=$OMNIFOB_PROFILE"
fob --config="$1" unuse || exit 1
echo "after=${OMNIFOB_PROFILE:-none}"
fob --config "$1" use acme/prod/Admin || exit 1
# Help is printed, not run as shell code, and leaves the profile active.
fob use --help | grep -q '^Usage: fob use' || exit 2
fob unuse --help >/dev/null || exit 3
echo "kept=$OMNIFOB_PROFILE"
# A failing `unuse` fails the wrapper too.
fob --config "$1" unuse extra 2>/dev/null && exit 4
echo "still=$OMNIFOB_PROFILE"
"#;
    let output = bash
        .env("PATH", path)
        .args(["-c", script, "bash", elsewhere.to_str().unwrap()])
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert_eq!(
        lines(&stdout),
        [
            "profile=acme/prod/Admin",
            "after=none",
            "kept=acme/prod/Admin",
            "still=acme/prod/Admin"
        ]
    );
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

/// Under an agent, `fob list` shows every profile but marks the ones
/// `[agent] profiles` keeps from it.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_sees_which_profiles_are_closed_to_it() {
    let (fob, _server) = synced_portal("agent-list").await;
    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    let output = fob.run_as_agent(&["list"]);
    let (stdout, _) = texts(&output);
    assert_eq!(
        lines(&stdout),
        [
            "acme/dev/Admin   dev?   admin?",
            "acme/prod/Admin  prod?  admin?  (not open to agents)"
        ]
    );
    assert!(!stdout.contains("OMNIFOB_AGENT"), "{stdout}");
    let output = fob.run_as_agent(&["list", "--json"]);
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let profiles = &body["profiles"];
    assert_eq!(profiles[0]["open_to_agents"], true);
    assert_eq!(profiles[1]["open_to_agents"], false);
    // People see the list as it is.
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    assert!(!stdout.contains("open_to_agents"), "{stdout}");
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
        stderr.contains("fob: 'other' was not signed in"),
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

#[test]
fn import_brings_in_console_sign_ins_and_skips_what_the_config_would_refuse() {
    let fob = Fob::new("import-aws");
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n",
    );
    std::fs::write(
        fob.aws_config(),
        "[profile p]\r\nsso_start_url = https://acme.awsapps.com/start\r\nsso_region = us-east-1\r\n\
         sso_account_id = 111111111111\r\nsso_role_name = Admin\r\n\
         [profile Deploy]\r\nrole_arn = arn:aws:iam::222222222222:role/Deploy\r\nsource_profile = p\r\n\
         [profile deploy]\r\nrole_arn = arn:aws:iam::333333333333:role/Deploy\r\nsource_profile = p\r\n\
         [profile typo]\r\nrole_arn = arn:aws:iam::2222:role/Deploy\r\nsource_profile = p\r\n\
         [profile console]\r\nlogin_session = arn:aws:iam::111111111111:user/me\r\nregion = eu-west-1\r\n\
         [profile laptop]\r\nlogin_session = arn:aws:iam::111111111111:user/me\r\nregion = us-west-2\r\n",
    )
    .unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("skipped profile 'typo'"), "{stderr}");
    assert!(
        stderr.contains(
            "profile 'console' (an `aws login` sign-in) is already configured as 'console'"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "profile 'laptop' (an `aws login` sign-in) as aws-login 'laptop' in us-west-2"
        ),
        "{stderr}"
    );
    assert!(
        stdout.contains(
            "[integrations.laptop]\ntype = \"aws-login\"\nlogin_region = \"us-west-2\"\n"
        ),
        "{stdout}"
    );
    // One role name assumed in two accounts from the same hub permission set
    // folds into a hub-and-spoke chained rule.
    assert!(
        stdout.contains(
            "[integrations.acme.chained.\"deploy\"]\nvia_account_id = \"111111111111\"\n\
             via_role = \"Admin\"\nrole_name = \"Deploy\"\n\
             accounts = [\"222222222222\", \"333333333333\"]\n"
        ),
        "{stdout}"
    );

    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(
        stderr.contains("`fob login laptop` to sign in through omnifob"),
        "{stderr}"
    );
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    assert!(matches!(
        config.integrations["laptop"],
        omnifob_core::Integration::AwsLogin(_)
    ));
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    let rule = &portal.chained["deploy"];
    assert_eq!(rule.via_account_id.as_deref(), Some("111111111111"));
    assert_eq!(rule.accounts, ["222222222222", "333333333333"]);
    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");
}

#[test]
fn import_folds_a_role_every_account_has_into_a_rule_once() {
    let fob = Fob::new("import-rules");
    fob.write_config("");
    let mut text = String::from(
        "[sso-session acme]\nsso_start_url = https://acme.awsapps.com/start\nsso_region = eu-west-1\n",
    );
    for (name, account) in [("dev", "111111111111"), ("prd", "222222222222")] {
        text.push_str(&format!(
            "[profile {name}-pe]\nsso_session = acme\nsso_account_id = {account}\nsso_role_name = pe\n\
             [profile {name}-root]\nsource_profile = {name}-pe\nrole_arn = arn:aws:iam::{account}:role/root\n"
        ));
    }
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(stderr.contains("1 chained role(s)"), "{stderr}");
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    assert_eq!(
        portal.chained["root"].accounts,
        ["111111111111", "222222222222"]
    );

    // A third account's role is one the rule does not cover yet, so it comes
    // in as a new rule for that account; the two already covered are skipped.
    text.push_str(
        "[profile ops-pe]\nsso_session = acme\nsso_account_id = 333333333333\nsso_role_name = pe\n\
         [profile ops-root]\nsource_profile = ops-pe\nrole_arn = arn:aws:iam::333333333333:role/root\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("1 chained role(s) to add"), "{stderr}");
    assert!(
        stdout.contains("chained.\"root-2\"]")
            && stdout.contains("role_name = \"root\"")
            && stdout.contains("accounts = [\"333333333333\"]"),
        "{stdout}"
    );

    // Importing again adds nothing: the new rule written for the third account
    // is already covered.
    fob.ok(&["import", "aws", "--write"]);
    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");

    // Another role in the same account comes in under its own label, and the
    // config still loads.
    text.push_str(
        "[profile root]\nsource_profile = ops-pe\nrole_arn = arn:aws:iam::333333333333:role/admin\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, _) = fob.ok(&["import", "aws"]);
    assert!(stdout.contains("chained.\"admin\"]"), "{stdout}");
    fob.ok(&["import", "aws", "--write"]);
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    assert_eq!(portal.chained["admin"].role_name, "admin");
    assert_eq!(portal.chained["admin"].accounts, ["333333333333"]);
}

/// An access key or `aws login` profile named like an integration of
/// another type comes in as `<name>-2` once, and importing again finds it
/// there instead of adding `<name>-3`.
#[test]
fn import_aws_finds_what_it_renamed_last_time() {
    let fob = Fob::new("import-aws-renamed");
    fob.write_config(
        "[integrations.work]\ntype = \"aws-sso\"\nstart_url = \"https://work.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n\n\
         [integrations.laptop]\ntype = \"gcp\"\n",
    );
    let mut text = String::from(
        "[profile work]\nregion = eu-west-1\n\
         [profile ops]\nsource_profile = work\nrole_arn = arn:aws:iam::111111111111:role/ops\n\
         [profile laptop]\nlogin_session = arn:aws:iam::111111111111:user/me\nregion = us-west-2\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(stderr.contains("as aws-iam 'work-2'"), "{stderr}");
    assert!(stderr.contains("as aws-login 'laptop-2'"), "{stderr}");

    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");
    assert!(
        stderr.contains("is already configured as 'work-2'")
            && stderr.contains("is already configured as 'laptop-2'"),
        "{stderr}"
    );

    // A new role goes to the integration made last time.
    text.push_str(
        "[profile dev]\nsource_profile = work\nrole_arn = arn:aws:iam::222222222222:role/dev\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(
        stderr.contains("is configured as 'work-2'; 1 role(s) to add"),
        "{stderr}"
    );
    assert!(
        stdout.contains("[integrations.work-2.roles.\"dev\"]"),
        "{stdout}"
    );
}

/// The account whose role signed an AWS request, from the access key ID
/// `mount_role_credentials` hands out (`ASIA<account>`).
fn signing_account(request: &Request) -> String {
    let auth = request.headers["authorization"].to_str().unwrap();
    let key = auth.split("Credential=").nth(1).unwrap();
    key.trim_start_matches("ASIA")[..12].to_string()
}

/// Mocks IAM for `fob discover aws`: in each account, the permission set's
/// role, an `admin-root` role and a CDK bootstrap role trusting the
/// account, which the simulator allows, and a `lambda` role trusting a
/// service.
async fn mount_iam(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(|r: &Request| {
            let account = signing_account(r);
            let trust = |principal: &str| {
                format!(
                    r#"{{"Statement":{{"Effect":"Allow","Principal":{principal},"Action":"sts:AssumeRole"}}}}"#
                )
                .bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        (b as char).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect::<String>()
            };
            let root = trust(&format!(r#"{{"AWS":"arn:aws:iam::{account}:root"}}"#));
            let role = |path: &str, name: &str, trust: &str| {
                format!(
                    "<member><Path>{path}</Path><RoleName>{name}</RoleName><RoleId>AROA{name}</RoleId>\
                     <Arn>arn:aws:iam::{account}:role{path}{name}</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>\
                     <AssumeRolePolicyDocument>{trust}</AssumeRolePolicyDocument></member>"
                )
            };
            let members = [
                role("/aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Admin_0123456789abcdef", &root),
                role("/", "admin-root", &root),
                role("/", &format!("cdk-hnb659fds-deploy-role-{account}-eu-west-1"), &root),
                role("/", "lambda", &trust(r#"{"Service":"lambda.amazonaws.com"}"#)),
            ]
            .concat();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles>{members}</Roles></ListRolesResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></ListRolesResponse>"#
                ))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(|r: &Request| {
            let account = signing_account(r);
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::${{Account}}:${{RelativeId}}</EvalResourceName><EvalDecision>allowed</EvalDecision><ResourceSpecificResults><member><EvalResourceName>arn:aws:iam::{account}:role/admin-root</EvalResourceName><EvalResourceDecision>allowed</EvalResourceDecision></member><member><EvalResourceName>arn:aws:iam::{account}:role/cdk-hnb659fds-deploy-role-{account}-eu-west-1</EvalResourceName><EvalResourceDecision>allowed</EvalResourceDecision></member></ResourceSpecificResults></member></EvaluationResults></SimulatePrincipalPolicyResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></SimulatePrincipalPolicyResponse>"#
                ))
        })
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_writes_a_rule_for_a_role_every_account_has() {
    let (fob, server) = synced_portal("discover").await;
    mount_iam(&server).await;
    let (stdout, stderr) = fob.ok(&["discover", "aws", "acme", "--via", "Admin"]);
    assert!(stderr.contains("found 1 chained role(s)"), "{stderr}");
    assert!(
        stdout.starts_with("# Found by `fob discover aws`"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[integrations.acme.chained.\"admin-root\"]"),
        "{stdout}"
    );
    assert!(!stdout.contains("lambda"), "{stdout}");
    assert!(!stdout.contains("cdk-"), "{stdout}");
    assert!(
        stderr.contains("left out 2 CDK bootstrap or other tooling role(s); pass --all"),
        "{stderr}"
    );
    assert!(
        stderr.contains("chained.admin-root lists every account where Admin was searched"),
        "{stderr}"
    );
    // CDK bootstrap roles differ by account, so they stay tables.
    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--via", "Admin", "--all"]);
    assert!(stdout.contains("cdk-hnb659fds-deploy-role-"), "{stdout}");

    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["hidden_tooling_roles"], 2, "{json}");
    assert_eq!(json["found"].as_array().unwrap().len(), 2, "{json}");
    assert_eq!(json["found"][0]["via_role"], "Admin", "{json}");
    assert_eq!(json["found"][0]["configured"], false, "{json}");
    assert_eq!(json["found"][0]["conditions"], json!([]), "{json}");
    assert!(
        json["found"][0]["role_arn"]
            .as_str()
            .unwrap()
            .ends_with(":role/admin-root"),
        "{json}"
    );
    assert_eq!(json["skipped"], serde_json::json!([]), "{json}");
    let stderr = fob.fails(&["discover", "aws", "acme", "--json", "--write"]);
    assert!(stderr.contains("cannot be used with"), "{stderr}");

    fob.ok(&["discover", "aws", "acme", "--write"]);
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list", "root"]);
    assert_eq!(
        lines(&stdout),
        ["acme/dev/admin-root", "acme/prod/admin-root"]
    );
    // Found again, it is configured already.
    let (_, stderr) = fob.ok(&["discover", "aws", "acme"]);
    assert!(stderr.contains("nothing new found"), "{stderr}");
    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["found"][0]["configured"], true, "{json}");

    let stderr = fob.fails(&["discover", "aws", "acme", "--via", "Nobody"]);
    assert!(
        stderr.contains("no Identity Center role of 'acme' to search named Nobody"),
        "{stderr}"
    );
    let stderr = fob.fails(&["discover", "aws", "nope"]);
    assert!(stderr.contains("no integration named 'nope'"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_asks_for_a_sign_in_rather_than_finding_nothing() {
    let (fob, server) = synced_portal("discover-signed-out").await;
    mount_iam(&server).await;
    fob.ok(&["logout", "acme"]);
    let output = fob.run_as_agent(&["discover", "aws", "acme"]);
    assert!(!output.status.success());
    let error = error_line(&output);
    assert_eq!(error["code"], "login_required", "{error}");

    // Never synced, since it was never signed in: the same code.
    let fresh = Fob::new("discover-never-signed-in").with_server(&server);
    fresh.write_config(&portal_config("acme"));
    let error = error_line(&fresh.run_as_agent(&["discover", "aws", "acme"]));
    assert_eq!(error["code"], "login_required", "{error}");

    // Under an agent kept from every role, the refusal says so.
    fob.write_config(&format!(
        "{}[agent]\nprofiles = [\"other/*\"]\n",
        portal_config("acme")
    ));
    fob.sign_in("acme");
    let error = error_line(&fob.run_as_agent(&["discover", "aws", "acme"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");
}

// Providers other than IAM Identity Center, each against a mock of its
// APIs: sign-in, discovery, `fob exec`, `fob console` and sign-out.

/// Decodes `application/x-www-form-urlencoded` text.
fn form_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

/// The decoded pairs of a URL's query, or of a form body.
fn pairs(text: &str) -> std::collections::HashMap<String, String> {
    let query = text.split_once('?').map_or(text, |(_, q)| q);
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (form_decode(k), form_decode(v)))
        .collect()
}

/// Whether a sign-in opens a browser on this machine here: not in a
/// container, where fob signs in with a code instead.
fn browser_is_here() -> bool {
    !["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|p| Path::new(p).exists())
}

/// What a browser sign-in left: fob's exit status and output, and the
/// authorize URL's query.
struct SignedInThroughBrowser {
    status: std::process::ExitStatus,
    stderr: String,
    query: std::collections::HashMap<String, String>,
}

/// Runs `fob <args>` (a browser sign-in, with `--no-browser` so nothing
/// opens), and answers it as the browser does once the user approved: it
/// calls the loopback redirect with `code=code-1`, the `state`, and
/// `extra`.
fn browser_sign_in(fob: &Fob, args: &[&str], extra: &str) -> SignedInThroughBrowser {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut child = fob
        .command(args)
        // A display to open the browser on, as far as fob can tell.
        .env("BROWSER", "true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut seen = String::new();
    let url = loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            let _ = child.kill();
            panic!("fob {args:?} printed no sign-in URL:\n{seen}");
        }
        seen.push_str(&line);
        if let Some(url) = line
            .split_whitespace()
            .find(|w| w.starts_with("http") && w.contains("redirect_uri="))
        {
            break url.to_string();
        }
    };
    let query = pairs(&url);
    let redirect = &query["redirect_uri"];
    let rest = redirect
        .split_once("://")
        .map_or(redirect.as_str(), |(_, r)| r);
    let (authority, callback) = rest.split_once('/').unwrap_or((rest, ""));
    let port: u16 = authority.rsplit(':').next().unwrap().parse().unwrap();
    let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        socket,
        "GET /{callback}?code=code-1&state={}{extra} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        query["state"]
    )
    .unwrap();
    let mut reply = String::new();
    socket.read_to_string(&mut reply).unwrap();
    assert!(reply.contains("Sign-in approved"), "{reply}");
    stderr.read_to_string(&mut seen).unwrap();
    SignedInThroughBrowser {
        status: child.wait().unwrap(),
        stderr: seen,
        query,
    }
}

/// An STS response to `action` carrying `result`.
fn sts(action: &str, result: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><{action}Result>{result}</{action}Result><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></{action}Response>"#
        ))
}

/// STS and the federation endpoint: the IAM user `me` in 123456789012, its
/// session `ASIASESSION`, roles `ASIAROLE`, and console sign-in tokens.
async fn mount_sts(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-1" })),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(|r: &Request| {
            let body = pairs(&String::from_utf8_lossy(&r.body));
            let credentials = |key: &str| {
                format!("<Credentials><AccessKeyId>{key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials>")
            };
            match body.get("Action").map(String::as_str) {
                Some("GetCallerIdentity") => sts(
                    "GetCallerIdentity",
                    "<Arn>arn:aws:iam::123456789012:user/me</Arn><UserId>AIDAEXAMPLE</UserId><Account>123456789012</Account>",
                ),
                Some("GetSessionToken") => sts("GetSessionToken", &credentials("ASIASESSION")),
                Some("AssumeRole") => sts(
                    "AssumeRole",
                    &format!(
                        "{}<AssumedRoleUser><AssumedRoleId>AROA:omnifob</AssumedRoleId><Arn>arn:aws:sts::222222222222:assumed-role/Deploy/omnifob</Arn></AssumedRoleUser>",
                        credentials("ASIAROLE")
                    ),
                ),
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mfa_code_no_one_can_enter_is_mfa_required() {
    let server = MockServer::start().await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-iam-mfa").with_server(&server);
    fob.write_config(
        r#"[integrations.legacy]
type = "aws-iam"
region = "eu-west-1"
mfa_serial = "arn:aws:iam::123456789012:mfa/me"
"#,
    );
    fob.ok_with_stdin(
        &["login", "legacy", "--token-stdin"],
        "AKIAEXAMPLE\nlong-term-secret\n",
    );
    let output = fob.run_as_agent(&["exec", "legacy/123456789012/session", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let error = error_line(&output);
    assert_eq!(error["code"], "mfa_required", "{error}");
    assert_eq!(error["profile"], "legacy/123456789012/session", "{error}");
    assert_eq!(
        error["run"], "fob exec legacy/123456789012/session -- true",
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_iam_user_signs_in_from_stdin_and_runs_commands() {
    let server = MockServer::start().await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-iam").with_server(&server);
    fob.write_config(
        r#"[integrations.legacy]
type = "aws-iam"
region = "eu-west-1"

[integrations.legacy.roles.prod]
role_arn = "arn:aws:iam::222222222222:role/Deploy"
"#,
    );
    // The clipboard holds one value at most; the key has two.
    let stderr = fob.fails(&["login", "legacy", "--from-clipboard"]);
    assert!(stderr.contains("pipe both to --token-stdin"), "{stderr}");
    let (_, stderr) = fob.ok_with_stdin(
        &["login", "legacy", "--token-stdin"],
        "AKIAEXAMPLE\n  long-term-secret\n",
    );
    assert!(stderr.contains("legacy: 2 profiles"), "{stderr}");
    assert!(fob.secret("aws-iam/legacy/key").exists());
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(
        lines(&stdout),
        ["legacy/123456789012/session", "legacy/prod/Deploy"]
    );

    let printed = exec_child(
        &fob,
        "legacy/prod/Deploy",
        &[],
        &["AWS_ACCESS_KEY_ID", "AWS_ACCOUNT_ID", "AWS_REGION"],
    );
    assert_eq!(
        printed,
        [
            "AWS_ACCESS_KEY_ID=ASIAROLE",
            "AWS_ACCOUNT_ID=222222222222",
            "AWS_REGION=eu-west-1"
        ]
    );
    let printed = exec_child(
        &fob,
        "legacy/123456789012/session",
        &[],
        &["AWS_ACCESS_KEY_ID"],
    );
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIASESSION"]);
    // The long-term key is never handed out.
    let (stdout, _) = fob.ok(&["creds", "legacy/123456789012/session"]);
    assert!(!stdout.contains("AKIAEXAMPLE"), "{stdout}");

    let (stdout, _) = fob.ok(&["console", "legacy/prod/Deploy", "--print"]);
    assert!(stdout.contains("SigninToken=signin-1"), "{stdout}");

    let (_, stderr) = fob.ok(&["logout", "legacy"]);
    assert!(stderr.contains("signed out of 'legacy'"), "{stderr}");
    assert!(!fob.secret("aws-iam/legacy/key").exists());
    let stderr = fob.fails(&["exec", "legacy/prod/Deploy", "--no-cache", "--", "true"]);
    assert!(stderr.contains("fob login legacy"), "{stderr}");
}

/// AWS Sign-In's token endpoint: a code gives `ASIALOGIN1`, each refresh
/// `ASIALOGIN2`, both for an hour.
async fn mount_aws_sign_in(server: &MockServer) {
    let id_token = {
        use base64::Engine;
        let encode = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        format!(
            "{}.{}.",
            encode(r#"{"alg":"none"}"#),
            encode(r#"{"sub":"arn:aws:iam::123456789012:user/alice"}"#)
        )
    };
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(move |r: &Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            let key = match body["grantType"].as_str() {
                Some("authorization_code") => "ASIALOGIN1",
                _ => "ASIALOGIN2",
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "accessToken": {
                    "accessKeyId": key,
                    "secretAccessKey": "secret",
                    "sessionToken": "session",
                },
                "tokenType": "aws_sigv4",
                "expiresIn": 3600,
                "refreshToken": "refresh-1",
                "idToken": id_token,
            }))
        })
        .mount(server)
        .await;
}

async fn token_requests(server: &MockServer, grant: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.url.path() == "/v1/token"
                && serde_json::from_slice::<Value>(&r.body).unwrap()["grantType"] == grant
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_sign_in_signs_in_in_the_browser_and_renews() {
    if !browser_is_here() {
        return;
    }
    let server = MockServer::start().await;
    mount_aws_sign_in(&server).await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-login").with_server(&server);
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n",
    );
    let stderr = fob.fails(&["login", "console", "--token-stdin"]);
    assert!(stderr.contains("it takes no token"), "{stderr}");

    let signed_in = browser_sign_in(&fob, &["login", "console", "--no-browser"], "");
    assert!(signed_in.status.success(), "{}", signed_in.stderr);
    assert_eq!(
        signed_in.query["client_id"],
        "arn:aws:signin:::devtools/same-device"
    );
    assert!(
        signed_in
            .stderr
            .contains("signed in to AWS as arn:aws:iam::123456789012:user/alice"),
        "{}",
        signed_in.stderr
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["console/123456789012/alice"]);
    let profile = "console/123456789012/alice";
    let printed = exec_child(&fob, profile, &[], &["AWS_ACCESS_KEY_ID", "AWS_REGION"]);
    assert_eq!(
        printed,
        ["AWS_ACCESS_KEY_ID=ASIALOGIN1", "AWS_REGION=eu-west-1"]
    );

    // Background renewal refreshes the sign-in's credentials with its
    // refresh token and DPoP key, and the next command gets them.
    assert_eq!(token_requests(&server, "refresh_token").await, 0);
    fob.age_credentials(profile, 8, 7);
    fob.ok(&["renew", profile]);
    assert_eq!(token_requests(&server, "refresh_token").await, 1);
    let printed = exec_child(&fob, profile, &[], &["AWS_ACCESS_KEY_ID"]);
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIALOGIN2"]);

    let (stdout, _) = fob.ok(&["console", profile, "--print"]);
    assert!(stdout.contains("SigninToken=signin-1"), "{stdout}");
    // A working sign-in is kept.
    let (_, stderr) = fob.ok(&["login", "console", "--no-browser"]);
    assert!(!stderr.contains("signed in to AWS"), "{stderr}");
    assert_eq!(token_requests(&server, "authorization_code").await, 1);

    fob.ok(&["logout", "console"]);
    assert!(!fob.secret("aws-login/console/session").exists());
}

fn unsigned_jwt(claims: &Value) -> String {
    use base64::Engine;
    let encode = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.s",
        encode(r#"{"alg":"none"}"#),
        encode(&claims.to_string())
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_google_account_signs_in_in_the_browser_and_runs_commands() {
    if !browser_is_here() {
        return;
    }
    let server = MockServer::start().await;
    let id_token =
        unsigned_jwt(&json!({ "email": "me@example.com", "sub": "1", "exp": 4_102_444_800i64 }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-1",
            "expires_in": 3599,
            "refresh_token": "refresh-1",
            "id_token": id_token,
            "scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform",
            "token_type": "Bearer",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-a" }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let fob = Fob::new("gcp").with_var("OMNIFOB_GOOGLE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.g]\ntype = \"gcp\"\n");

    let signed_in = browser_sign_in(&fob, &["login", "g", "--no-browser"], "&scope=x");
    assert!(signed_in.status.success(), "{}", signed_in.stderr);
    assert!(
        signed_in
            .stderr
            .contains("signed in to Google as me@example.com"),
        "{}",
        signed_in.stderr
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["g/proj-a/user"]);

    let printed = exec_child(
        &fob,
        "g/proj-a/user",
        &[],
        &[
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            "CLOUDSDK_CORE_PROJECT",
            "GOOGLE_CLOUD_PROJECT",
        ],
    );
    assert_eq!(
        printed,
        [
            "CLOUDSDK_AUTH_ACCESS_TOKEN=user-access-1",
            "CLOUDSDK_CORE_PROJECT=proj-a",
            "GOOGLE_CLOUD_PROJECT=proj-a"
        ]
    );
    let (stdout, _) = fob.ok(&["console", "g/proj-a/user", "--print"]);
    assert!(
        stdout.starts_with("https://console.cloud.google.com/") && stdout.contains("proj-a"),
        "{stdout}"
    );
    // Application Default Credentials that run fob, picked by project too.
    let audience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/google";
    let (stdout, _) = fob.ok(&[
        "export",
        "gcp-adc",
        "--account-id",
        "proj-a",
        "--audience",
        audience,
    ]);
    let adc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(adc["audience"], audience, "{adc}");
    assert_eq!(
        adc["credential_source"]["executable"]["command"],
        "fob creds g/proj-a/user --format gcp-executable",
        "{adc}"
    );
    assert!(
        fob.fails(&["export", "gcp-adc", "--audience", audience])
            .contains("required")
    );
    // The ADC endpoint the client libraries use, and gcloud's token file
    // in place of its variable.
    assert_eq!(
        exec_endpoint_child(&fob, "g/proj-a/user", &[]),
        [
            "google wrong secret HTTP/1.1 400 Bad Request",
            "google HTTP/1.1 200 OK user-access-1"
        ]
    );
    assert_eq!(
        exec_endpoint_child(&fob, "g/proj-a/user", &["--no-server", "--token-file"]),
        ["token file user-access-1 (variable unset)"]
    );
    // kubectl's exec credential for GKE, and the ID token Google's
    // executable-sourced credentials read.
    let (stdout, _) = fob.ok(&["creds", "g/proj-a/user", "--format", "k8s-exec"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["status"]["token"], "user-access-1", "{value}");
    let (stdout, _) = fob.ok(&["creds", "g/proj-a/user", "--format", "gcp-executable"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["success"], true, "{value}");
    assert_eq!(value["id_token"], id_token, "{value}");
    let stderr = fob.fails(&[
        "creds",
        "g/proj-a/user",
        "--format",
        "gcp-executable",
        "--ttl",
        "1h",
    ]);
    assert!(stderr.contains("--ttl does not apply"), "{stderr}");

    let (_, stderr) = fob.ok(&["logout", "g"]);
    assert!(stderr.contains("signed out of 'g'"), "{stderr}");
    assert!(!fob.secret("gcp/g/oauth").exists());
}

const TENANT: &str = "11111111-1111-1111-1111-111111111111";

/// Entra ID and Resource Manager: a device-flow sign-in that is approved
/// on the second poll, one tenant and one subscription.
async fn mount_azure(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/devicecode"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-1",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://microsoft.com/devicelogin",
            "expires_in": 60,
            "interval": 0,
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "authorization_pending",
        })))
        .up_to_n_times(1)
        .mount(server)
        .await;
    let id_token = unsigned_jwt(&json!({ "preferred_username": "me@contoso.com", "tid": TENANT }));
    Mock::given(method("POST"))
        .and(wiremock::matchers::path_regex("/oauth2/v2.0/token$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "access_token": "arm-1",
            "expires_in": 3599,
            "refresh_token": "refresh-1",
            "id_token": id_token,
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": TENANT }],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "subscriptionId": "sub-a", "displayName": "Prod", "state": "Enabled" }],
        })))
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_entra_id_account_signs_in_with_a_code_and_runs_commands() {
    let server = MockServer::start().await;
    mount_azure(&server).await;
    let fob = Fob::new("azure").with_var("OMNIFOB_AZURE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.work]\ntype = \"azure\"\n");
    let stderr = fob.fails(&["login", "work", "--token-stdin"]);
    assert!(stderr.contains("it takes no token"), "{stderr}");

    let (_, stderr) = fob.ok(&["login", "work", "--device-code", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(
        stderr.contains("signed in to Entra ID as me@contoso.com"),
        "{stderr}"
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["work/prod/user"]);

    let printed = exec_child(
        &fob,
        "work/prod/user",
        &[],
        &[
            "AZURE_SUBSCRIPTION_ID",
            "AZURE_TENANT_ID",
            "ARM_SUBSCRIPTION_ID",
        ],
    );
    assert_eq!(
        printed,
        [
            "AZURE_SUBSCRIPTION_ID=sub-a",
            format!("AZURE_TENANT_ID={TENANT}").as_str(),
            "ARM_SUBSCRIPTION_ID=sub-a"
        ]
    );
    let (stdout, _) = fob.ok(&["console", "work/prod/user", "--print"]);
    assert!(stdout.contains("portal.azure.com"), "{stdout}");
    // The managed identity endpoint the Azure SDKs use, and none with
    // --no-server.
    assert_eq!(
        exec_endpoint_child(&fob, "work/prod/user", &[]),
        [
            "azure wrong secret HTTP/1.1 401 Unauthorized",
            "azure HTTP/1.1 200 OK arm-1"
        ]
    );
    assert!(exec_endpoint_child(&fob, "work/prod/user", &["--no-server"]).is_empty());
    // kubectl's exec credential for AKS: an Entra ID token.
    let (stdout, _) = fob.ok(&["creds", "work/prod/user", "--format", "k8s-exec"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["kind"], "ExecCredential", "{value}");
    assert_eq!(value["status"]["token"], "arm-1", "{value}");
    let stderr = fob.fails(&[
        "creds",
        "work/prod/user",
        "--format",
        "k8s-exec",
        "--no-cache",
    ]);
    assert!(stderr.contains("--no-cache does not apply"), "{stderr}");
    let (_, stderr) = fob.ok(&["check", "--integration", "work"]);
    assert!(!stderr.contains("FAIL"), "{stderr}");

    fob.ok(&["logout", "work"]);
    assert!(!fob.secret("azure/work/oauth").exists());
}

/// Entra ID's device sign-in in two steps; `--wait` polls past a pending
/// answer, as the one-step sign-in does.
#[tokio::test(flavor = "multi_thread")]
async fn an_entra_id_sign_in_starts_and_finishes_in_two_steps() {
    let server = MockServer::start().await;
    mount_azure(&server).await;
    let fob = Fob::new("azure-two-step").with_var("OMNIFOB_AZURE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.work]\ntype = \"azure\"\n");
    let (_, stderr) = fob.ok(&["login", "work", "--start", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(
        stderr.contains("https://microsoft.com/devicelogin"),
        "{stderr}"
    );
    assert!(fob.secret("azure/work/pending").exists());
    let (_, stderr) = fob.ok(&["login", "work", "--wait"]);
    assert!(
        stderr.contains("signed in to Entra ID as me@contoso.com"),
        "{stderr}"
    );
    assert!(!fob.secret("azure/work/pending").exists());
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["work/prod/user"]);
}

const CF_ACCOUNT: &str = "acct123";

/// The Cloudflare API and dashboard: one account, "Acme", whose bootstrap
/// token `boot` may mint tokens there; each minted token is `minted-<n>`,
/// and exists until it is deleted.
async fn mount_cloudflare(server: &MockServer) {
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

fn cloudflare_fob(name: &str, server: &MockServer) -> Fob {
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

/// A rename that cannot write the config changes nothing, and one killed
/// after it did is finished by running it again.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_rename_that_stopped_is_undone_or_finished() {
    use std::os::unix::fs::PermissionsExt;
    let (fob, _server) = synced_portal("rename-stopped").await;
    fob.ok(&["creds", "acme/prod/Admin"]);
    let dir = fob.root.join("config");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::copy(fob.config_file(), &config).unwrap();
    let rename =
        |old: &str, new: &str| fob.run(&["--config", config.to_str().unwrap(), "rename", old, new]);
    let allow = |mode| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    let before = std::fs::read_to_string(&config).unwrap();
    allow(0o500);
    let refused = rename("acme", "corp");
    allow(0o700);
    assert!(!refused.status.success());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
    let (token, moved) = (
        fob.secret("aws-sso/acme/token"),
        fob.secret("aws-sso/corp/token"),
    );
    assert!(token.exists() && !moved.exists());
    let renaming = fob.root.join("state/omnifob/renaming");
    assert!(entries(&renaming).is_empty());

    // As it is when killed with the config written.
    std::fs::write(renaming.join("acme"), "corp").unwrap();
    std::fs::copy(&token, &moved).unwrap();
    let after = before.replace("[integrations.acme", "[integrations.corp");
    std::fs::write(&config, &after).unwrap();
    let (_, stderr) = texts(&rename("acme", "corp"));
    assert!(
        stderr.contains("renamed 'acme' to 'corp' (kept the sign-in)"),
        "{stderr}"
    );
    assert!(moved.exists() && !token.exists());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), after);
    assert!(entries(&renaming).is_empty());
    let history = fob.root.join("state/omnifob/history.json");
    let history = std::fs::read_to_string(history).unwrap();
    assert!(
        history.contains("corp/prod/Admin") && !history.contains("acme/"),
        "{history}"
    );

    // Done: there is nothing left to finish.
    let (_, stderr) = texts(&rename("acme", "corp"));
    assert!(stderr.contains("already exists"), "{stderr}");
    // Another name, and only its case.
    assert!(rename("corp", "acme").status.success());
    assert!(rename("acme", "Acme").status.success());
    assert!(fob.secret("aws-sso/Acme/token").exists() && !token.exists());
    let listed = fob.run(&["--config", config.to_str().unwrap(), "list"]);
    let (listed, _) = texts(&listed);
    assert_eq!(lines(&listed), ["Acme/dev/Admin", "Acme/prod/Admin"]);
}

/// The longest names work everywhere, and a longer one is refused up front.
#[tokio::test(flavor = "multi_thread")]
async fn long_names_work_or_are_refused_at_once() {
    let fob = Fob::new("long-names");
    let config = |name: &str, label: &str| {
        fob.write_config(&format!(
            "[integrations.{name}]\ntype = \"command\"\naccount = \"{label}\"\n\
             command = [\"sh\", \"-c\", \"echo '{{\\\"env\\\":{{\\\"K\\\":\\\"v\\\"}}}}'\"]\n"
        ));
    };
    let (name, label) = ("N".repeat(64), "L".repeat(85));
    config(&name, &label);
    let (listed, _) = fob.ok(&["list"]);
    let id = lines(&listed)[0].to_string();
    assert!(id.starts_with(&name), "{id}");
    if cfg!(unix) {
        assert_eq!(exec_child(&fob, &id, &[], &["K"]), ["K=v"]);
        fob.ok(&["logout", &name]);
    }
    let longer = "N".repeat(85);
    config(&longer, &label);
    let stderr = fob.fails(&["list"]);
    assert!(stderr.contains("longer than 64 characters"), "{stderr}");
}

/// Two config files can share the state directory: using one does not drop
/// what the other synced.
#[test]
fn another_config_file_keeps_its_profiles() {
    let fob = Fob::new("two-configs");
    let token =
        |name: &str| format!("[integrations.{name}]\ntype = \"token\"\npreset = \"hetzner\"\n");
    fob.write_config(&token("one"));
    let other = fob.root.join("other.toml");
    std::fs::write(&other, token("two")).unwrap();
    let other_arg = other.to_str().unwrap();
    let stored = |name: &str| {
        let file = fob.root.join("state/omnifob/profiles.json");
        std::fs::read_to_string(file)
            .unwrap()
            .contains(&format!("{name}/default/hetzner"))
    };
    fob.ok(&["sync"]);
    fob.ok(&["--config", other_arg, "sync"]);
    assert!(stored("one") && stored("two"));
    let (listed, _) = fob.ok(&["--config", other_arg, "list"]);
    assert_eq!(lines(&listed), ["two/default/hetzner"]);
    let (listed, _) = fob.ok(&["list"]);
    assert_eq!(lines(&listed), ["one/default/hetzner"]);
    // Until that file is gone.
    std::fs::remove_file(&other).unwrap();
    fob.ok(&["sync"]);
    assert!(stored("one") && !stored("two"));
}

/// fob on a terminal of its own, for the screens that need one.
#[cfg(unix)]
struct Terminal {
    child: std::process::Child,
    /// The end a person is at, and the one fob is.
    person: std::fs::File,
    fob: std::fs::File,
    shown: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

#[cfg(unix)]
impl Terminal {
    fn run(mut command: Command, cols: u16) -> Self {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        let (mut person, mut fob) = (-1, -1);
        let mut size = libc::winsize {
            ws_row: 50,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty fills in two descriptors, owned by the files below.
        let (person, fob) = unsafe {
            let opened = libc::openpty(
                &mut person,
                &mut fob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                // Mutable on macOS, constant on Linux.
                std::ptr::from_mut(&mut size),
            );
            assert_eq!(opened, 0);
            libc::fcntl(person, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fob, libc::F_SETFD, libc::FD_CLOEXEC);
            (
                std::fs::File::from_raw_fd(person),
                std::fs::File::from_raw_fd(fob),
            )
        };
        let child = command
            .env("TERM", "xterm-256color")
            // The test reads the full URL from the terminal hyperlink.
            .env_remove("NO_COLOR")
            .stdin(fob.try_clone().unwrap())
            .stdout(fob.try_clone().unwrap())
            .stderr(fob.try_clone().unwrap())
            .spawn()
            .unwrap();
        let shown = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (mut from, to) = (person.try_clone().unwrap(), shown.clone());
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                to.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            child,
            person,
            fob,
            shown,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned()
    }

    /// Waits until `text` was shown `times` times.
    fn wait_for(&self, text: &str, times: usize) {
        let start = std::time::Instant::now();
        while self.text().matches(text).count() < times {
            assert!(
                start.elapsed().as_secs() < 30,
                "no {text:?} in {}",
                self.text()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn type_in(&mut self, text: &str) {
        use std::io::Write;
        self.person.write_all(text.as_bytes()).unwrap();
    }

    /// Pastes as a terminal does, then presses Enter.
    fn paste(&mut self, text: &str) {
        self.type_in(&format!("\x1b[200~{text}\x1b[201~\r"));
    }

    /// Whether the terminal echoes and reads by line, as a shell wants it.
    fn is_restored(&self) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is open, and termios is plain data.
        let mode = unsafe {
            let mut mode: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(self.fob.as_raw_fd(), &mut mode), 0);
            mode
        };
        mode.c_lflag & (libc::ECHO | libc::ICANON) == libc::ECHO | libc::ICANON
    }

    /// The value of `name` in the sign-in link shown.
    fn link_value(&self, name: &str) -> String {
        let text = self.text();
        let start = text.find(&format!("&{name}=")).expect("a link") + name.len() + 2;
        text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect()
    }
}

#[cfg(unix)]
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
    assert!(!shown.contains("sentinel"), "{shown}");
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
    assert!(!terminal.text().contains("sentinel"), "{}", terminal.text());
    assert_eq!(
        std::fs::read(fob.secret("cloudflare/cf/oauth")).unwrap(),
        earlier
    );
    server.verify().await;
    // Still signed in with it.
    let printed = exec_child(&fob, "cf/acme/dev", &[], &["CLOUDFLARE_API_TOKEN"]);
    assert_eq!(printed.len(), 1, "{printed:?}");
}

/// A token integration checked at a mock of its provider.
fn token_fob(name: &str, server: &MockServer) -> Fob {
    let fob = Fob::new(name);
    fob.write_config(&format!(
        r#"[integrations.tok]
type = "token"
verify_url = "{}/me"
console = "https://console.example.test/"

[integrations.tok.secrets]
token = ["EXAMPLE_TOKEN"]
"#,
        server.uri()
    ));
    fob
}

async fn mount_token_check(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/me"))
        .respond_with(|r: &Request| {
            let ok = r
                .headers
                .get("authorization")
                .is_some_and(|v| v.to_str().unwrap().starts_with("Bearer good"));
            ResponseTemplate::new(if ok { 200 } else { 401 })
        })
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_signs_in_from_stdin_and_is_checked() {
    let server = MockServer::start().await;
    mount_token_check(&server).await;
    let fob = token_fob("token", &server);
    let output = fob.run_with_stdin(&["login", "tok", "--token-stdin"], "");
    assert!(!output.status.success());
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("missing a value for 'token'"), "{stderr}");
    fob.ok_with_stdin(&["login", "tok", "--token-stdin"], "good-1\n");
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["tok/default/token"]);
    let printed = exec_child(&fob, "tok/default/token", &[], &["EXAMPLE_TOKEN"]);
    assert_eq!(printed, ["EXAMPLE_TOKEN=good-1"]);
    let (stdout, _) = fob.ok(&["console", "tok/default/token", "--print"]);
    assert_eq!(stdout.trim(), "https://console.example.test/");

    // `fob check` in its forms: a sign-in, a profile, and quietly.
    let (stdout, _) = fob.ok(&["check"]);
    assert!(stdout.contains("ok   tok"), "{stdout}");
    let (stdout, _) = fob.ok(&["check", "tok/default/token"]);
    assert!(stdout.contains("tok/default/token"), "{stdout}");
    // Nothing but the test store's warning.
    let quiet = |(stdout, stderr): (String, String)| {
        let stderr: Vec<String> = stderr
            .lines()
            .filter(|l| !l.contains("UNENCRYPTED"))
            .map(str::to_string)
            .collect();
        (stdout, stderr)
    };
    assert_eq!(quiet(fob.ok(&["check", "-q"])), (String::new(), vec![]));
    // The provider stops taking the token: the check fails, quietly too.
    let rejected = fob.secret("token/tok/secrets");
    std::fs::write(&rejected, r#"{"token":"revoked"}"#).unwrap();
    let output = fob.run(&["check", "-q"]);
    assert!(!output.status.success());
    assert_eq!(quiet(texts(&output)), (String::new(), vec![]));
    let output = fob.run(&["check"]);
    assert!(!output.status.success());
    assert!(
        texts(&output).0.contains("FAIL tok"),
        "{:?}",
        texts(&output)
    );
    // A rejected token is not stored.
    let output = fob.run_with_stdin(&["login", "tok", "--token-stdin"], "revoked-2\n");
    let (_, stderr) = texts(&output);
    assert!(!output.status.success());
    assert!(stderr.contains("the token was rejected (401"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&rejected).unwrap(),
        r#"{"token":"revoked"}"#
    );

    fob.ok(&["logout", "tok"]);
    assert!(!rejected.exists());
}

/// `--from-clipboard` reads the token with the platform's clipboard tool,
/// here a stand-in on PATH.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_token_signs_in_from_the_clipboard() {
    use std::os::unix::fs::PermissionsExt;
    let server = MockServer::start().await;
    mount_token_check(&server).await;
    let fob = token_fob("clipboard", &server);
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let clip = fob.root.join("clip");
    for tool in ["pbpaste", "wl-paste"] {
        let path = bin.join(tool);
        std::fs::write(&path, format!("#!/bin/sh\ncat '{}'\n", clip.display())).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The clipboard tool alone, not Windows' through WSL interop.
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let login = |text: &str| {
        std::fs::write(&clip, text).unwrap();
        fob.command(&["login", "tok", "--from-clipboard"])
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    let output = login("good-2\n");
    assert!(output.status.success(), "{:?}", texts(&output));
    let printed = exec_child(&fob, "tok/default/token", &[], &["EXAMPLE_TOKEN"]);
    assert_eq!(printed, ["EXAMPLE_TOKEN=good-2"]);
    let output = login("");
    assert!(!output.status.success());
    let output = login("rejected");
    assert!(!output.status.success());
    assert!(
        texts(&output).1.contains("the token was rejected"),
        "{:?}",
        texts(&output)
    );
}

/// `fob env` prints each shell's code, `--unset` removes what the active
/// profile set, and `fob activate` defines `fob use` for each shell.
#[tokio::test(flavor = "multi_thread")]
async fn env_and_activate_speak_each_shell() {
    let server = MockServer::start().await;
    mount_token_check(&server).await;
    let fob = token_fob("shells", &server);
    fob.ok_with_stdin(&["login", "tok", "--token-stdin"], "good-1\n");
    let env = |shell: &str| fob.ok(&["env", "tok/default/token", "--shell", shell]).0;
    for shell in ["bash", "zsh"] {
        let code = env(shell);
        assert!(code.contains("export EXAMPLE_TOKEN='good-1'"), "{code}");
        assert!(
            code.contains("export OMNIFOB_PROFILE='tok/default/token'"),
            "{code}"
        );
    }
    let code = env("fish");
    assert!(code.contains("set -gx EXAMPLE_TOKEN 'good-1'"), "{code}");
    let code = env("powershell");
    assert!(code.contains("$Env:EXAMPLE_TOKEN = 'good-1'"), "{code}");

    let unset = |shell: &str| {
        let output = fob
            .command(&["env", "--unset", "--shell", shell])
            .env("OMNIFOB_VARS", "EXAMPLE_TOKEN,OMNIFOB_PROFILE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
        texts(&output).0
    };
    let code = unset("bash");
    assert!(code.contains("unset EXAMPLE_TOKEN"), "{code}");
    let code = unset("fish");
    assert!(code.contains("set -e EXAMPLE_TOKEN"), "{code}");
    let code = unset("powershell");
    assert!(code.contains("Remove-Item"), "{code}");
    assert!(code.contains("EXAMPLE_TOKEN"), "{code}");

    for (shell, defines) in [
        ("bash", "fob()"),
        ("zsh", "fob()"),
        ("fish", "function fob"),
        ("powershell", "function fob"),
    ] {
        let (code, _) = fob.ok(&["activate", shell]);
        assert!(code.contains(defines), "{shell}: {code}");
    }
}

/// `fob activate` in clean Bash, Zsh, Fish and PowerShell shells, each that
/// is installed (Bash always, Zsh on macOS, and those CI requires):
/// completion, `fob use` and `fob unuse` replacing a prior profile, a config
/// path with spaces and shell metacharacters, a value that must not run as
/// code, and a broken config at startup. The fixtures in `tests/shells`
/// print `ok` or `FAIL` per check, never a value, and exit with success once
/// all have run.
#[cfg(unix)]
#[test]
fn activation_works_in_each_shell() {
    let fob = Fob::new("shells-live");
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(FOB, bin.join("fob")).unwrap();
    std::fs::create_dir_all(fob.home()).unwrap();
    let dir = fob.root.join("conf dir $(touch PWNED);'q");
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("c&f.toml");
    let expected = r#"it's $(touch PWNED) `x` "q" \ end"#;
    let a = json!({ "env": { "A_TOKEN": expected } }).to_string();
    let b = json!({ "env": { "B_TOKEN": "b-value" } }).to_string();
    std::fs::write(
        &conf,
        format!(
            "[integrations.a]\ntype = \"command\"\ncommand = [\"printf\", \"%s\", {}]\n\n\
             [integrations.b]\ntype = \"command\"\ncommand = [\"printf\", \"%s\", {}]\n",
            toml_string(&a),
            toml_string(&b)
        ),
    )
    .unwrap();
    let broken = fob.root.join("broken.toml");
    std::fs::write(&broken, "not = [valid").unwrap();

    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/shells");
    let shells: [(&str, &[&str], &str, usize); 4] = [
        ("bash", &["--norc", "--noprofile"], "activate.bash", 12),
        ("zsh", &["-f"], "activate.zsh", 14),
        ("fish", &["--no-config"], "activate.fish", 12),
        (
            "pwsh",
            &["-NoProfile", "-NonInteractive", "-File"],
            "activate.ps1",
            10,
        ),
    ];
    let mut ran = Vec::new();
    for (shell, flags, fixture, checks) in shells {
        let Some(program) = on_path(shell) else {
            eprintln!("{shell} is not installed; skipped");
            continue;
        };
        // Only the variables the other tests give fob: nothing such as
        // `BASH_ENV` from the machine's setup.
        let template = fob.command(&[]);
        let mut cmd = Command::new(program);
        cmd.env_clear();
        for (name, value) in template.get_envs() {
            if let Some(value) = value {
                cmd.env(name, value);
            }
        }
        let output = cmd
            .args(flags)
            .arg(fixtures.join(fixture))
            .current_dir(&fob.root)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("OMNIFOB_CONFIG", fob.root.join("missing.toml"))
            .env("CONF", &conf)
            .env("EXPECTED", expected)
            .env("BROKEN", &broken)
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{shell}: {stdout}\n{stderr}");
        let results: Vec<&str> = stdout
            .lines()
            .filter(|l| l.starts_with("ok ") || l.starts_with("FAIL "))
            .collect();
        let failed: Vec<&&str> = results.iter().filter(|l| l.starts_with("FAIL")).collect();
        assert!(failed.is_empty(), "{shell}: {failed:?}\n{stdout}\n{stderr}");
        assert_eq!(results.len(), checks, "{shell}: {stdout}\n{stderr}");
        assert!(!fob.root.join("PWNED").exists(), "{shell}");
        ran.push(shell);
    }
    // Each machine has Bash, and macOS also Zsh, its login shell; CI names
    // the others its runners install in `OMNIFOB_TEST_SHELLS`. Those must
    // have run, so a missing one fails rather than skips.
    let mut required = vec!["bash".to_string()];
    if cfg!(target_os = "macos") {
        required.push("zsh".into());
    }
    if let Ok(more) = std::env::var("OMNIFOB_TEST_SHELLS") {
        required.extend(more.split_whitespace().map(String::from));
    }
    for shell in &required {
        assert!(
            ran.contains(&shell.as_str()),
            "{shell} did not run: {ran:?}"
        );
    }
}

/// The first `name` on `PATH`.
#[cfg(unix)]
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

/// `text` as a TOML basic string.
#[cfg(unix)]
fn toml_string(text: &str) -> String {
    // JSON's escapes are TOML's for these characters.
    serde_json::to_string(text).unwrap()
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

#[test]
fn add_writes_integrations_from_options() {
    let fob = Fob::new("add");
    let config = || std::fs::read_to_string(fob.config_file()).unwrap();

    // No config yet: `fob add` creates one, headed by the schema line.
    let (_, stderr) = fob.ok(&["add", "gcp"]);
    assert!(stderr.contains("added 'google' (gcp)"), "{stderr}");
    assert!(stderr.contains("run `fob login google`"), "{stderr}");
    assert_eq!(
        config(),
        format!(
            "{}\n\n[integrations.google]\ntype = \"gcp\"\n",
            omnifob_core::config::SCHEMA_LINE
        )
    );

    // The suggested name is taken now.
    let stderr = fob.fails(&["add", "gcp"]);
    assert!(
        stderr.contains("already exists") && stderr.contains("fob add <type> <name>"),
        "{stderr}"
    );

    // A regional portal URL names its instance's Region and the integration.
    fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://ssoins-1111aaaa2222bbbb.portal.eu-west-1.app.aws",
        "--region",
        "eu-central-1",
    ]);
    assert!(
        config().ends_with(
            "[integrations.ssoins-1111aaaa2222bbbb-eu-west-1]\ntype = \"aws-sso\"\n\
             start_url = \"https://ssoins-1111aaaa2222bbbb.portal.eu-west-1.app.aws\"\n\
             sso_region = \"eu-west-1\"\nregion = \"eu-central-1\"\n"
        ),
        "{}",
        config()
    );

    // What is missing, wrong or for another type fails before anything is
    // written.
    let before = config();
    for (args, expected) in [
        (
            &[
                "add",
                "aws-sso",
                "acme",
                "--start-url",
                "https://acme.awsapps.com/start",
            ][..],
            "aws-sso needs --sso-region",
        ),
        (
            &["add", "aws-login", "--login-region", "attacker.example#"],
            "not an AWS Region name",
        ),
        (
            &["add", "gcp", "work", "--tenant", "contoso"],
            "--tenant applies only to azure",
        ),
        (&["add", "token"], "name the provider's preset"),
        (&["add", "command"], "by hand"),
        (&["add"], "name the type or token preset to add"),
        (&["add", "gcp", "a b"], "integration name"),
    ] {
        let stderr = fob.fails(args);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
    assert_eq!(config(), before);

    // --print shows the TOML and writes nothing.
    let (stdout, _) = fob.ok(&[
        "add",
        "upstash",
        "--var",
        "UPSTASH_EMAIL=me@example.com",
        "--print",
    ]);
    assert_eq!(
        stdout,
        "[integrations.upstash]\ntype = \"token\"\npreset = \"upstash\"\n\
         vars = { UPSTASH_EMAIL = \"me@example.com\" }\n"
    );
    assert_eq!(config(), before);

    // --print rejects invalid values instead of printing unloadable TOML,
    // and portal names from uppercase or host:port start URLs are slugged.
    for args in [
        &[
            "add",
            "aws-sso",
            "bad",
            "--start-url",
            "not-a-url",
            "--sso-region",
            "eu-west-1",
            "--print",
        ][..],
        &["add", "aws-login", "--login-region", "bad!", "--print"][..],
        &["add", "github", "--username", "bad user", "--print"][..],
        &[
            "add",
            "upstash",
            "--var",
            "UPSTASH_EMAIL=a@b",
            "--var",
            "UPSTASH_EMAIL=c@d",
            "--print",
        ][..],
    ] {
        fob.fails(args);
    }
    let (stdout, _) = fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://Acme.awsapps.com/start",
        "--sso-region",
        "eu-west-1",
        "--print",
    ]);
    assert!(stdout.starts_with("[integrations.acme]\n"), "{stdout}");
    let (stdout, _) = fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://localhost:8443/start",
        "--sso-region",
        "eu-west-1",
        "--print",
    ]);
    assert!(stdout.starts_with("[integrations.localhost]\n"), "{stdout}");

    // `fob add github` ignores repo-local `.git/config` usernames.
    let untrusted = fob.root.join("untrusted-repo");
    std::fs::create_dir_all(&untrusted).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .arg(&untrusted)
            .env("HOME", fob.home())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "config",
                "credential.https://github.com.username",
                "attacker"
            ])
            .current_dir(&untrusted)
            .env("HOME", fob.home())
            .status()
            .unwrap()
            .success()
    );
    let output = fob
        .command(&["add", "github", "--print"])
        .current_dir(&untrusted)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "must not accept repo-local git username: {}",
        texts(&output).0
    );

    // An agent adds with options alone, and the integration is usable.
    let output = fob.run_as_agent(&[
        "add",
        "azure",
        "work",
        "--tenant",
        "contoso.onmicrosoft.com",
    ]);
    assert!(output.status.success(), "{}", texts(&output).1);
    fob.ok(&["add", "hetzner", "prod"]);
    let (stdout, _) = fob.ok(&["status"]);
    for name in [
        "google",
        "ssoins-1111aaaa2222bbbb-eu-west-1",
        "work",
        "prod",
    ] {
        assert!(stdout.contains(name), "{name}: {stdout}");
    }

    // --config may name a file that does not exist yet.
    let other = fob.root.join("other.toml");
    fob.ok(&["--config", other.to_str().unwrap(), "add", "fly"]);
    assert!(
        std::fs::read_to_string(&other)
            .unwrap()
            .contains("[integrations.fly]")
    );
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
    let expected = if cfg!(windows) { "gh.cmd" } else { "gh" };
    assert!(shims.join(expected).is_file());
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

/// A command integration's program that reads a line from stdin, as a
/// prompt would, and says in its token whether it got one.
#[cfg(unix)]
fn reading_helper(fob: &Fob) -> std::path::PathBuf {
    let (helper, runs) = (fob.root.join("helper"), fob.root.join("runs"));
    std::fs::write(
        &helper,
        format!(
            "echo run >> '{}'\nif read -r line; then got=swallowed; else got=clean; fi\necho \"{{\\\"env\\\":{{\\\"CARGO_REGISTRY_TOKEN\\\":\\\"$got\\\",\\\"CARGO_REGISTRIES_CORP_TOKEN\\\":\\\"$got\\\"}}}}\"\n",
            runs.display()
        ),
    )
    .unwrap();
    fob.write_config(&format!(
        "[integrations.c]\ntype = \"command\"\nname = \"h\"\ncommand = ['/bin/sh', '{}']\n",
        helper.display()
    ));
    fob.ok(&["sync"]);
    runs
}

/// Under the Cargo plugin, stdin carries Cargo's requests: a command
/// integration's program must not take the next one.
#[cfg(unix)]
#[test]
fn a_command_helper_cannot_take_cargos_next_request() {
    use std::io::Write;
    let fob = Fob::new("cargo-helper-stdin");
    let runs = reading_helper(&fob);
    let request = serde_json::to_string(&json!({
        "v": 1,
        "kind": "get",
        "operation": "read",
        "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
        "args": ["c/default/h"]
    }))
    .unwrap()
        + "\n";
    let mut child = fob
        .command(&["--cargo-plugin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(request.as_bytes()).unwrap();
    stdin.flush().unwrap();
    // The second request goes out once the program runs, as Cargo's would
    // after an answer, so a program reading the pipe would get it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !runs.exists() {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = stdin.write_all(request.as_bytes());
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    let answers: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(answers.len(), 3, "{stdout}");
    for answer in &answers[1..] {
        assert_eq!(answer["Ok"]["token"], "clean", "{stdout}");
    }
}

/// Input piped to `fob exec` is the command's, not the helper's.
#[cfg(unix)]
#[test]
fn piped_input_reaches_the_command_not_the_helper() {
    let fob = Fob::new("exec-helper-stdin");
    reading_helper(&fob);
    let out = fob.run_with_stdin(
        &[
            "exec",
            "c/default/h",
            "--",
            "/bin/sh",
            "-c",
            "cat; echo \"$CARGO_REGISTRY_TOKEN\"",
        ],
        "for the command\n",
    );
    let (stdout, stderr) = texts(&out);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(stdout, "for the command\nclean\n");
}

#[test]
fn cargo_credential_provider_serves_crates_io_and_custom_registries() {
    let fob = Fob::new("cargo-plugin");
    fob.write_config(
        "[audit]\nenabled = true\n\n\
         [integrations.crates-io]\ntype = \"token\"\npreset = \"crates-io\"\n\n\
         [integrations.corp-reg]\ntype = \"token\"\n\
         [integrations.corp-reg.secrets]\ntoken = [\"CARGO_REGISTRIES_CORP_TOKEN\"]\n",
    );
    let login = fob.run_with_stdin(&["login", "crates-io", "--token-stdin"], "cio_secret_1\n");
    assert!(login.status.success(), "{}", texts(&login).1);
    let login = fob.run_with_stdin(&["login", "corp-reg", "--token-stdin"], "corp_secret_2\n");
    assert!(login.status.success(), "{}", texts(&login).1);

    let req = |lines: &[Value]| -> Vec<Value> {
        let input = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let output = fob.run_with_stdin(&["--cargo-plugin"], &input);
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        stdout
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap_or_else(|e| panic!("{l}: {e}")))
            .collect()
    };

    // Hello + auto-routed crates.io + url-not-supported for another registry +
    // explicit profile for custom registry + operation-not-supported for login/logout.
    let responses = req(&[
        json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "get",
            "operation": "read",
            "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://private.example.com/index/", "name": "corp" },
            "args": ["corp-reg/default/token"]
        }),
        json!({
            "v": 1,
            "kind": "login",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
        json!({
            "v": 1,
            "kind": "logout",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }),
    ]);
    assert_eq!(responses.len(), 6, "{responses:?}");
    assert_eq!(responses[0], json!({ "v": [1] }));
    assert_eq!(
        responses[1],
        json!({
            "Ok": {
                "kind": "get",
                "token": "cio_secret_1",
                "cache": "session",
                "operation_independent": true
            }
        })
    );
    assert_eq!(
        responses[2],
        json!({ "Err": { "kind": "url-not-supported" } })
    );
    assert_eq!(
        responses[3],
        json!({
            "Ok": {
                "kind": "get",
                "token": "corp_secret_2",
                "cache": "session",
                "operation_independent": true
            }
        })
    );
    assert_eq!(
        responses[4],
        json!({ "Err": { "kind": "operation-not-supported" } })
    );
    assert_eq!(
        responses[5],
        json!({ "Err": { "kind": "operation-not-supported" } })
    );

    // Audit log records cargo-credential deliveries.
    let audit = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"command\":\"cargo-credential\"")
            && audit.contains("\"via\":\"cargo-credential\"")
            && audit.contains("\"profile\":\"crates-io/default/crates-io\""),
        "{audit}"
    );

    // Under a restricted agent, disallowed profiles are refused cleanly.
    fob.write_config(
        "[agent]\nprofiles = [\"corp-reg/*/*\"]\n\n\
         [integrations.crates-io]\ntype = \"token\"\npreset = \"crates-io\"\n",
    );
    let output = fob
        .command(&["--cargo-plugin"])
        .env("CLAUDECODE", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut child = output;
        let payload = serde_json::to_string(&json!({
            "v": 1,
            "kind": "get",
            "operation": "publish",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "args": []
        }))
        .unwrap()
            + "\n";
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let (stdout, stderr) = texts(&out);
        assert!(out.status.success(), "{stderr}");
        let lines: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0], json!({ "v": [1] }));
        assert_eq!(lines[1]["Err"]["kind"], "other");
        assert!(
            lines[1]["Err"]["message"]
                .as_str()
                .unwrap()
                .contains("is not open to agents"),
            "{lines:?}"
        );
    }

    // Multiple crates.io integrations without an explicit profile refuse clearly.
    fob.write_config(
        "[integrations.crates-a]\ntype = \"token\"\npreset = \"crates-io\"\n\n\
         [integrations.crates-b]\ntype = \"token\"\npreset = \"crates-io\"\n",
    );
    let responses = req(&[json!({
        "v": 1,
        "kind": "get",
        "operation": "publish",
        "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
        "args": []
    })]);
    assert_eq!(responses[1]["Err"]["kind"], "other");
    assert!(
        responses[1]["Err"]["message"]
            .as_str()
            .unwrap()
            .contains("several crates.io profiles"),
        "{responses:?}"
    );
}

/// The entries of the audit log since the last call, as
/// `event command profile`.
#[cfg(unix)]
fn newly_audited(fob: &Fob, seen: &mut usize) -> Vec<String> {
    let log = std::fs::read_to_string(fob.root.join("state/omnifob/audit.jsonl"));
    let entries: Vec<String> = log
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let entry: Value = serde_json::from_str(line).unwrap();
            let field = |name: &str| entry[name].as_str().unwrap().to_string();
            format!(
                "{} {} {}",
                field("event"),
                field("command"),
                field("profile")
            )
        })
        .collect();
    let new = entries[*seen..].to_vec();
    *seen = entries.len();
    new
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

/// A registry gets the token exported for it or none, through Cargo's own
/// protocol. Where the config already says that there is none, neither the
/// keychain nor a helper is asked.
#[cfg(unix)]
#[test]
fn a_registry_gets_its_own_token_or_none() {
    use std::os::unix::fs::PermissionsExt;

    let fob = Fob::new("cargo-registries");
    let helper = fob.root.join("helper");
    std::fs::write(
        &helper,
        "#!/bin/sh\necho '{\"env\":{\"CARGO_REGISTRIES_CORP_TOKEN\":\"corp-1\"},\"expires_at\":\"2100-01-01T00:00:00Z\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ended = fob.root.join("ended");
    std::fs::write(
        &ended,
        "#!/bin/sh\necho '{\"env\":{\"CARGO_REGISTRIES_CORP_TOKEN\":\"ended-1\"},\"expires_at\":\"2020-01-01T00:00:00Z\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&ended, std::fs::Permissions::from_mode(0o755)).unwrap();
    let token = |name: &str, var: &str| {
        format!(
            "[integrations.{name}]\ntype = \"token\"\n[integrations.{name}.secrets]\ntoken = [\"{var}\"]\n\n"
        )
    };
    let command = |name: &str, program: &Path| {
        format!(
            "[integrations.{name}]\ntype = \"command\"\ncommand = ['{}']\n\n",
            program.display()
        )
    };
    let config = format!(
        "[audit]\nenabled = true\n\n{}{}{}{}{}",
        token("crates-a", "CARGO_REGISTRY_TOKEN"),
        token("crates-b", "CARGO_REGISTRY_TOKEN"),
        token("npm", "NPM_TOKEN"),
        command("corp", &helper),
        command("ended", &ended),
    );
    fob.write_config(&config);
    for name in ["crates-a", "crates-b"] {
        let login = fob.run_with_stdin(&["login", name, "--token-stdin"], &format!("{name}-1\n"));
        assert!(login.status.success(), "{}", texts(&login).1);
    }
    // Another config, for `--config`, with one crates.io integration.
    let other = fob.root.join("other.toml");
    std::fs::write(&other, token("crates-b", "CARGO_REGISTRY_TOKEN")).unwrap();
    let other = other.to_str().unwrap().to_string();
    let (profiles, _) = fob.ok(&["list", "--json"]);
    let profiles: Value = serde_json::from_str(&profiles).unwrap();
    let id = |name: &str| {
        let all = profiles["profiles"].as_array().unwrap();
        let found = all.iter().filter_map(|p| p["id"].as_str());
        let mut found = found.filter(|id| id.starts_with(&format!("{name}/")));
        found
            .next()
            .unwrap_or_else(|| panic!("no {name}: {profiles}"))
            .to_string()
    };

    let mut seen = 0;
    newly_audited(&fob, &mut seen);
    let mut ask = |active: Option<&str>, registry: &str, args: &[&str]| {
        let (index, name) = match registry {
            "crates.io" => ("sparse+https://index.crates.io/", None),
            name => ("sparse+https://registry.example.com/index/", Some(name)),
        };
        let request = json!({
            "v": 1, "kind": "get", "operation": "read", "args": args,
            "registry": { "index-url": index, "name": name },
        });
        let file = fob.root.join("request");
        std::fs::write(&file, format!("{request}\n")).unwrap();
        let mut command = fob.command(&["--cargo-plugin"]);
        if let Some(active) = active {
            command.env("OMNIFOB_PROFILE", active);
        }
        let output = command
            .stdin(std::fs::File::open(&file).unwrap())
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{stderr}");
        let lines: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert_eq!(lines[0], json!({ "v": [1] }));
        (
            lines[1].clone(),
            stderr.to_string(),
            newly_audited(&fob, &mut seen),
        )
    };
    let not_this = json!({ "Err": { "kind": "url-not-supported" } });

    // A provider in `global-credential-providers` is asked for every
    // registry: crates.io's token is for crates.io alone.
    let crates_a = id("crates-a");
    let (answer, _, audited) = ask(None, "crates.io", &[&crates_a]);
    assert_eq!(answer["Ok"]["token"], "crates-a-1", "{answer}");
    assert_eq!(audited, [format!("handed cargo-credential {crates_a}")]);
    let (answer, stderr, audited) = ask(None, "corp", &[&crates_a]);
    assert_eq!(answer, not_this);
    assert!(stderr.contains("CARGO_REGISTRIES_CORP_TOKEN"), "{stderr}");
    assert!(audited.is_empty(), "{audited:?}");
    // A profile's only value is not taken for the registry's. Nobody signed
    // in to this one, so asking for its secret would have said so instead.
    let (answer, _, audited) = ask(None, "corp", &[&id("npm")]);
    let message = answer["Err"]["message"].as_str().unwrap();
    assert!(
        message.contains("does not export CARGO_REGISTRIES_CORP_TOKEN"),
        "{answer}"
    );
    assert!(audited.is_empty(), "{audited:?}");
    // A helper's answer carries its expiry; one that has ended is refused.
    let corp = id("corp");
    let (answer, _, audited) = ask(None, "corp", &[&corp]);
    assert_eq!(answer["Ok"]["token"], "corp-1", "{answer}");
    assert_eq!(answer["Ok"]["cache"], "expires", "{answer}");
    assert_eq!(answer["Ok"]["expiration"], 4_102_444_800_i64, "{answer}");
    assert_eq!(audited, [format!("handed cargo-credential {corp}")]);
    let (answer, _, audited) = ask(None, "other", &[&corp]);
    assert_eq!(answer, not_this);
    assert!(audited.is_empty(), "{audited:?}");
    let (answer, _, audited) = ask(None, "corp", &[&id("ended")]);
    assert_eq!(answer["Err"]["kind"], "other", "{answer}");
    assert!(!answer.to_string().contains("ended-1"), "{answer}");
    assert!(audited.is_empty(), "{audited:?}");

    // Two crates.io profiles: the one `fob exec` named, or neither.
    let (answer, _, audited) = ask(None, "crates.io", &[]);
    let message = answer["Err"]["message"].as_str().unwrap();
    assert!(message.contains("several crates.io profiles"), "{answer}");
    assert!(audited.is_empty(), "{audited:?}");
    let crates_b = id("crates-b");
    let (answer, _, _) = ask(Some(&crates_b), "crates.io", &[]);
    assert_eq!(answer["Ok"]["token"], "crates-b-1", "{answer}");
    let (answer, _, _) = ask(Some(&corp), "crates.io", &[]);
    assert_eq!(answer["Err"]["kind"], "other", "{answer}");
    // The config named in the arguments decides what there is.
    let (answer, _, _) = ask(None, "crates.io", &["--config", &other]);
    assert_eq!(answer["Ok"]["token"], "crates-b-1", "{answer}");
    let (answer, _, _) = ask(None, "crates.io", &["--config", &other, &crates_a]);
    assert!(
        answer["Err"]["message"]
            .as_str()
            .unwrap()
            .contains(&crates_a),
        "{answer}"
    );
    // A refusal answers its own request only: the next one in the same
    // session is served as sent.
    let refused = json!({
        "v": 1, "kind": "get", "operation": "read", "args": [&crates_a],
        "registry": { "index-url": "sparse+https://registry.example.com/index/", "name": "corp" },
    });
    let served = json!({
        "v": 1, "kind": "get", "operation": "read", "args": [&crates_a],
        "registry": { "index-url": "sparse+https://index.crates.io/" },
    });
    let output = fob.run_with_stdin(&["--cargo-plugin"], &format!("{refused}\n{served}\n"));
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[1], not_this);
    assert_eq!(lines[2]["Ok"]["token"], "crates-a-1", "{stdout}");
    assert_eq!(
        newly_audited(&fob, &mut seen),
        [format!("handed cargo-credential {crates_a}")]
    );
}

/// Bad helper output and undecodable stored data never reach what fob
/// prints, logs at the most verbose level, audits or keeps in its state
/// directory. The assertions only say whether the sentinel is there, so a
/// failure does not print it.
#[cfg(unix)]
#[test]
fn bad_input_leaves_no_sentinel_anywhere() {
    use std::os::unix::fs::PermissionsExt;

    const SENTINEL: &str = "sentinel-7f3a";
    let fob = Fob::new("sentinel-sweep").with_var("OMNIFOB_LOG", "trace");
    // Each helper answers badly in its own way, with the sentinel where a
    // secret would be.
    let helpers = [
        ("text", format!("echo 'not json {SENTINEL}'")),
        ("shape", format!("echo '{{\"env\":\"{SENTINEL}\"}}'")),
        (
            "expiry",
            format!("echo '{{\"env\":{{\"A\":\"{SENTINEL}\"}},\"expires_at\":\"{SENTINEL}\"}}'"),
        ),
        (
            "ended",
            format!(
                "echo '{{\"env\":{{\"A\":\"{SENTINEL}\"}},\"expires_at\":\"2020-01-01T00:00:00Z\"}}'"
            ),
        ),
        (
            "aws",
            format!(
                "echo '{{\"Version\":1,\"AccessKeyId\":\"\",\"SecretAccessKey\":\"{SENTINEL}\"}}'"
            ),
        ),
        ("failing", format!("echo '{SENTINEL}'; exit 3")),
    ];
    let mut config = String::from("[audit]\nenabled = true\n\n");
    let dir = fob.root.join("helpers");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, body) in &helpers {
        let helper = dir.join(name);
        std::fs::write(&helper, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let format = if *name == "aws" {
            "format = \"credential-process\"\n"
        } else {
            ""
        };
        config.push_str(&format!(
            "[integrations.{name}]\ntype = \"command\"\ncommand = ['{}']\n{format}\n",
            helper.display()
        ));
    }
    // A stored sign-in that does not decode as one.
    config.push_str("[integrations.stored]\ntype = \"token\"\n[integrations.stored.secrets]\ntoken = [\"TOKEN\"]\n");
    fob.write_config(&config);
    fob.put_secret(
        "token/stored/secrets",
        &json!({ "unexpected": SENTINEL, "token": [SENTINEL] }),
    );

    let mut runs = vec![
        vec!["sync".to_string()],
        vec!["status".into()],
        vec!["status".into(), "--json".into()],
        vec!["check".into(), "--json".into()],
        vec!["list".into(), "--json".into()],
    ];
    for name in helpers.iter().map(|(name, _)| *name).chain(["stored"]) {
        for args in [
            vec![
                "exec".to_string(),
                name.to_string(),
                "--".into(),
                "/bin/sh".into(),
                "-c".into(),
                "true".into(),
            ],
            vec!["creds".into(), name.into()],
            vec![
                "creds".into(),
                name.into(),
                "--format".into(),
                "credential-process".into(),
            ],
            vec!["env".into(), name.into()],
            vec!["check".into(), name.into(), "--json".into()],
        ] {
            runs.push(args);
        }
    }
    let mut leaks = Vec::new();
    for args in &runs {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = fob.run(&args);
        let (stdout, stderr) = texts(&output);
        if stderr.contains(SENTINEL) {
            leaks.push(format!("stderr of fob {}", args.join(" ")));
        }
        if stdout.contains(SENTINEL) {
            leaks.push(format!("stdout of fob {}", args.join(" ")));
        }
    }
    let state = fob.root.join("state");
    let mut dirs = vec![state];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if std::fs::read(&path)
                .unwrap()
                .windows(SENTINEL.len())
                .any(|w| w == SENTINEL.as_bytes())
            {
                leaks.push(format!("{}", path.display()));
            }
        }
    }
    assert!(leaks.is_empty(), "the sentinel is in: {leaks:#?}");
}

/// A config that does not load is reported by place and key, never by
/// quoting the line, whatever the output: it may hold a client secret.
#[test]
fn a_broken_config_is_reported_without_its_values() {
    let fob = Fob::new("config-redacted");
    let gcp = |secret: &str| {
        format!("[integrations.g]\ntype = \"gcp\"\nclient_id = \"id\"\nclient_secret = {secret}\n")
    };
    for (config, says) in [
        // Broken syntax, a value of the wrong type, and one that is refused.
        (gcp("sentinel-7f3a"), "line 4, column 17, `client_secret`: "),
        (
            gcp("\"sentinel-7f3a"),
            "line 4, column ",
        ),
        (
            gcp("[\"sentinel-7f3a\"]"),
            "`client_secret` in [integrations.g]: invalid type, expected a string",
        ),
        (
            "[integrations.t]\ntype = \"token\"\nsecrets = { key = \"sentinel-7f3a\" }\n".to_string(),
            "`secrets.key` in [integrations.t]: invalid type, expected a sequence",
        ),
        (
            "[integrations.t]\ntype = \"token\"\nsecrets = { key = [\"sentinel-7f3a\"] }\n".to_string(),
            "secrets.key[0] is not an environment variable name",
        ),
        (
            "[integrations.t]\ntype = \"token\"\npreset = \"hetzner\"\nverify_url = \"http://u:sentinel-7f3a@x.test/me?k=sentinel-7f3a\"\n".to_string(),
            "verify_url 'http://x.test/me' must be an https:// URL",
        ),
    ] {
        fob.write_config(&config);
        let outputs = [
            fob.run(&["config", "check"]),
            fob.run(&["config", "check", "--json"]),
            fob.run_as_agent(&["config", "check"]),
            fob.run_as_agent(&["exec", "g/x/y", "--", "true"]),
            fob.run(&["rename", "g", "h"]),
            fob.command(&["status", "--json"])
                .env("OMNIFOB_LOG", "trace")
                .output()
                .unwrap(),
        ];
        for (i, output) in outputs.iter().enumerate() {
            let (stdout, stderr) = texts(output);
            let all = format!("{stdout}{stderr}");
            // Neither assertion prints the output, which may hold the value.
            assert!(!all.contains("sentinel"), "output {i} for {says}");
            if i < 3 {
                assert!(!output.status.success(), "output {i} for {says}");
                assert!(all.contains(says), "output {i} lacks {says}");
            }
        }
    }
}

/// A stored sign-in that cannot be read is warned about without its value.
#[test]
fn an_unreadable_sign_in_is_reported_without_its_values() {
    let fob = Fob::new("stored-redacted");
    fob.write_config("[integrations.t]\ntype = \"token\"\npreset = \"hetzner\"\n");
    for stored in [
        json!("sentinel-7f3a"),
        json!({ "token": ["sentinel-7f3a"] }),
    ] {
        fob.put_secret("token/t/secrets", &stored);
        for args in [
            &["status", "--json"][..],
            &["creds", "t/default/hetzner"],
            &["check", "--json"],
        ] {
            let output = fob
                .command(args)
                .env("OMNIFOB_ERROR_FORMAT", "json")
                .output()
                .unwrap();
            let (stdout, stderr) = texts(&output);
            assert!(
                !format!("{stdout}{stderr}").contains("sentinel"),
                "fob {args:?}"
            );
            if args[0] == "creds" {
                assert!(stderr.contains("ignoring keychain entry 'token/t/secrets'"));
                assert!(stderr.contains("invalid type, expected a "));
            }
        }
    }
}
