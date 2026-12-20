//! End-to-end tests: each runs the built `fob` binary against its own
//! scratch config, state directory and plaintext test store
//! (`OMNIFOB_KEYRING=test-plaintext-files:<dir>`), with every provider call
//! sent to a local mock (`OMNIFOB_AWS_ENDPOINT`, `OMNIFOB_AZURE_ENDPOINT`,
//! `OMNIFOB_GOOGLE_ENDPOINT`, `OMNIFOB_CLOUDFLARE_API` and `_DASH`). Nothing
//! touches the real keychain, a browser or the network beyond localhost, so
//! the tests run in parallel; browser sign-ins are answered on fob's
//! loopback listener as the browser would.
//!
//! One test binary, as the provider suites in `omnifob-core` are: each binary
//! links the whole crate graph again. The children that `fob` runs by exact
//! test name stay here, at the root, so their names do not change.

mod support;

mod agents;
mod audit;
mod aws;
mod azure;
mod cargo;
mod cloudflare;
mod config;
mod exec;
mod gcp;
mod github;
mod leaks;
mod login;
mod output;
mod selection;
mod shell;
mod state;
mod sync;
mod token;

use support::http;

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
    if let Ok(paths) = std::env::var("OMNIFOB_E2E_EDIT_POLICIES") {
        let replacement = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"}]}"#;
        for file in paths.split(';').filter(|p| !p.is_empty()) {
            std::fs::write(file, replacement).unwrap();
        }
        for tag in ["first", "second"] {
            let reply = get(&token);
            let status = reply.lines().next().unwrap();
            let body: serde_json::Value =
                serde_json::from_str(reply.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            println!(
                "child: {tag} {status} {} {}",
                body["AccessKeyId"].as_str().unwrap(),
                body["Expiration"].as_str().unwrap()
            );
        }
        return;
    }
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
