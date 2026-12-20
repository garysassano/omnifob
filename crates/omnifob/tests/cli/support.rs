//! The harness: an isolated `fob` installation, a scripted terminal, children
//! that print what they were given, and the mocks most suites share.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

pub const FOB: &str = env!("CARGO_BIN_EXE_fob");
pub const START_URL: &str = "https://acme.awsapps.com/start";

/// One isolated fob installation in a scratch directory, removed on drop.
pub struct Fob {
    pub root: PathBuf,
    endpoint: Option<String>,
    /// Variables set for every command, such as the endpoints of providers
    /// other than AWS.
    vars: Vec<(String, String)>,
}

/// Makes a cached entry's credentials `issued` minutes old, with `left`
/// minutes to go.
pub fn age(entry: &mut Value, issued: i64, left: i64) {
    let now = Timestamp::now();
    let creds = &mut entry["credentials"];
    assert!(creds.is_object(), "no credentials in the entry");
    creds["issued_at"] = json!(now - SignedDuration::from_mins(issued));
    creds["expires_at"] = json!(now + SignedDuration::from_mins(left));
}

impl Fob {
    pub fn new(name: &str) -> Self {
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
    pub fn with_var(mut self, name: &str, value: &str) -> Self {
        self.vars.push((name.to_string(), value.to_string()));
        self
    }

    /// Stores `value` under the keychain key `key`, as a provider would.
    /// Makes a profile's cached credentials `issued` minutes old, with
    /// `left` minutes to go.
    pub fn age_credentials(&self, profile: &str, issued: i64, left: i64) {
        let file = self.secret(&format!("credentials/{profile}"));
        let mut entry: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        age(&mut entry, issued, left);
        std::fs::write(file, entry.to_string()).unwrap();
    }

    pub fn put_secret(&self, key: &str, value: &Value) {
        std::fs::create_dir_all(self.keyring()).unwrap();
        std::fs::write(self.secret(key), value.to_string()).unwrap();
    }

    /// Runs fob with `stdin` as its input, expecting success; returns
    /// stdout and stderr.
    pub fn ok_with_stdin(&self, args: &[&str], stdin: &str) -> (String, String) {
        let output = self.run_with_stdin(args, stdin);
        let (stdout, stderr) = texts(&output);
        assert!(
            output.status.success(),
            "fob {args:?} failed\nstdout: {stdout}\nstderr: {stderr}"
        );
        (stdout, stderr)
    }

    /// Runs fob with `stdin` as its input.
    pub fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Output {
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
    pub fn with_server(mut self, server: &MockServer) -> Self {
        self.endpoint = Some(server.uri());
        self
    }

    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    pub fn keyring(&self) -> PathBuf {
        self.root.join("keyring")
    }

    pub fn aws_config(&self) -> PathBuf {
        self.root.join("aws").join("config")
    }

    pub fn write_config(&self, text: &str) {
        std::fs::write(self.config_file(), text).unwrap();
    }

    /// The store's file for a keychain key, as the test store names it.
    pub fn secret(&self, key: &str) -> PathBuf {
        self.keyring()
            .join(omnifob_core::files::encode_key_filename(key))
    }

    /// Stores an Identity Center sign-in for `integration`, valid until 2100,
    /// as `fob login` would.
    pub fn sign_in(&self, integration: &str) {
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

    pub fn command(&self, args: &[&str]) -> Command {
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

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("running fob")
    }

    /// Runs fob as Claude Code runs commands.
    pub fn run_as_agent(&self, args: &[&str]) -> Output {
        self.command(args)
            .env("CLAUDECODE", "1")
            .output()
            .expect("running fob")
    }

    /// Runs fob, expecting success; returns stdout and stderr.
    pub fn ok(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args);
        let (stdout, stderr) = texts(&output);
        assert!(
            output.status.success(),
            "fob {args:?} failed\nstdout: {stdout}\nstderr: {stderr}"
        );
        (stdout, stderr)
    }

    /// Runs fob, expecting failure; returns stderr.
    pub fn fails(&self, args: &[&str]) -> String {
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
pub fn texts(output: &Output) -> (String, String) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).replace("\r\n", "\n");
    (text(&output.stdout), text(&output.stderr))
}

pub fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

pub fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

pub fn portal_config(name: &str) -> String {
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
pub async fn mount_portal(server: &MockServer, accounts: &[(&str, &str)]) {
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

pub fn query(request: &Request, name: &str) -> String {
    request
        .url
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// `GetRoleCredentials`: the access key names the account it is for.
pub async fn mount_role_credentials(server: &MockServer) {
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
pub fn assume_role(key: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>{key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA:omnifob</AssumedRoleId><Arn>arn:aws:sts::333333333333:assumed-role/Deploy/omnifob</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>"#
        ))
}

/// A portal signed in and synced: `acme/dev/Admin` and `acme/prod/Admin`.
pub async fn synced_portal(name: &str) -> (Fob, MockServer) {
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

/// Identity Center answers a device-flow sign-in at once: it registers
/// `client-1`, and the token comes back on the first poll.
pub async fn mount_device_sign_in(server: &MockServer) {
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

/// The `fob-error:` line that ends stderr under an agent, as JSON.
pub fn error_line(output: &Output) -> Value {
    let (_, stderr) = texts(output);
    let last = stderr.lines().last().unwrap_or_default();
    let json = last
        .strip_prefix("fob-error: ")
        .unwrap_or_else(|| panic!("no fob-error line: {stderr}"));
    serde_json::from_str(json).unwrap()
}

/// Runs `fob exec <profile> -- <this test binary>` with `env` added to
/// fob's environment; returns what the child printed of `names`.
pub fn exec_child(fob: &Fob, profile: &str, env: &[(&str, &str)], names: &[&str]) -> Vec<String> {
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

/// Sends one HTTP/1.1 request to a loopback `http://` URL; returns the
/// status line and the body.
pub fn http(url: &str, method: &str, headers: &[(&str, &str)], body: &str) -> (String, String) {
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

/// What `child_fetches_its_token_endpoints` printed, run by `fob exec
/// <profile> <flags>`.
pub fn exec_endpoint_child(fob: &Fob, profile: &str, flags: &[&str]) -> Vec<String> {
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
pub fn pairs(text: &str) -> std::collections::HashMap<String, String> {
    let query = text.split_once('?').map_or(text, |(_, q)| q);
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (form_decode(k), form_decode(v)))
        .collect()
}

/// Whether a sign-in opens a browser on this machine here: not in a
/// container, where fob signs in with a code instead.
pub fn browser_is_here() -> bool {
    !["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|p| Path::new(p).exists())
}

/// What a browser sign-in left: fob's exit status and output, and the
/// authorize URL's query.
pub struct SignedInThroughBrowser {
    pub status: std::process::ExitStatus,
    pub stderr: String,
    pub query: std::collections::HashMap<String, String>,
}

/// Runs `fob <args>` (a browser sign-in, with `--no-browser` so nothing
/// opens), and answers it as the browser does once the user approved: it
/// calls the loopback redirect with `code=code-1`, the `state`, and
/// `extra`.
pub fn browser_sign_in(fob: &Fob, args: &[&str], extra: &str) -> SignedInThroughBrowser {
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
pub fn sts(action: &str, result: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><{action}Result>{result}</{action}Result><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></{action}Response>"#
        ))
}

pub fn unsigned_jwt(claims: &Value) -> String {
    use base64::Engine;
    let encode = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.s",
        encode(r#"{"alg":"none"}"#),
        encode(&claims.to_string())
    )
}

/// fob on a terminal of its own, for the screens that need one.
#[cfg(unix)]
pub struct Terminal {
    pub child: std::process::Child,
    /// The end a person is at, and the one fob is.
    person: std::fs::File,
    fob: std::fs::File,
    shown: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stdout_reader: Option<std::thread::JoinHandle<Vec<u8>>>,
}

#[cfg(unix)]
impl Terminal {
    pub fn run(command: Command, cols: u16) -> Self {
        Self::spawn(command, cols, false)
    }

    /// Like [`Self::run`], but pipes stdout so callers can inspect raw output
    /// (such as `fob add --print`) without terminal escapes from stderr.
    pub fn run_piped_stdout(command: Command, cols: u16) -> Self {
        Self::spawn(command, cols, true)
    }

    fn spawn(mut command: Command, cols: u16, pipe_stdout: bool) -> Self {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        use std::process::Stdio;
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
        command
            .env("TERM", "xterm-256color")
            // The test reads the full URL from the terminal hyperlink.
            .env_remove("NO_COLOR")
            .stdin(fob.try_clone().unwrap())
            .stderr(fob.try_clone().unwrap());
        if pipe_stdout {
            command.stdout(Stdio::piped());
        } else {
            command.stdout(fob.try_clone().unwrap());
        }
        let mut child = command.spawn().unwrap();
        let stdout_reader = child.stdout.take().map(|mut out| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = out.read_to_end(&mut buf);
                buf
            })
        });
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
            stdout_reader,
        }
    }

    pub fn wait_stdout(&mut self) -> (std::process::ExitStatus, String) {
        let status = self.child.wait().unwrap();
        let out = self
            .stdout_reader
            .take()
            .map(|h| String::from_utf8_lossy(&h.join().unwrap()).into_owned())
            .unwrap_or_default();
        (status, out)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned()
    }

    /// Waits until `text` was shown `times` times.
    pub fn wait_for(&self, text: &str, times: usize) {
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

    pub fn type_in(&mut self, text: &str) {
        use std::io::Write;
        self.person.write_all(text.as_bytes()).unwrap();
    }

    /// Pastes as a terminal does, then presses Enter.
    pub fn paste(&mut self, text: &str) {
        self.type_in(&format!("\x1b[200~{text}\x1b[201~\r"));
    }

    /// Whether the terminal echoes and reads by line, as a shell wants it.
    pub fn is_restored(&self) -> bool {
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
    pub fn link_value(&self, name: &str) -> String {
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

/// The entries of the audit log since the last call, as
/// `event command profile`.
#[cfg(unix)]
pub fn newly_audited(fob: &Fob, seen: &mut usize) -> Vec<String> {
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
