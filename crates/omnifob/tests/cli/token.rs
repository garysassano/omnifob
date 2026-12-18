//! Token integrations: pasted, piped or from the clipboard, and checked.

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::support::{Fob, exec_child, lines, texts};

/// A token integration checked at a mock of its provider.
pub fn token_fob(name: &str, server: &MockServer) -> Fob {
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

pub async fn mount_token_check(server: &MockServer) {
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
