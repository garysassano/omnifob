//! IAM Identity Center sign-in, renewal and portal calls against a mock of
//! the OIDC and portal APIs. Secrets go to an in-memory store, never the
//! keychain.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::support::Scratch;
use omnifob_core::config::{AwsSsoConfig, Config, Integration};
use omnifob_core::providers::aws::{self, sso::Flow};
use omnifob_core::providers::{self, SignIn, SignedOutReason};
use omnifob_core::{Context, Endpoints, Error, store};
use serde_json::{Value, json};
use wiremock::matchers::{
    body_partial_json, body_string_contains, header, method, path, query_param,
};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const START_URL: &str = "https://acme.awsapps.com/start";

async fn setup() -> (Scratch, MockServer) {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        aws: Some(server.uri()),
        ..Default::default()
    };
    let context = Context::builder()
        .endpoints(endpoints)
        .mfa_prompt(|_| Ok("123456".to_string()));
    (Scratch::with("omnifob-aws-test", context), server)
}

fn config() -> AwsSsoConfig {
    let text = format!(
        r#"
        [integrations.acme]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        "#
    );
    match Config::parse(&text)
        .unwrap()
        .integrations
        .remove("acme")
        .unwrap()
    {
        Integration::AwsSso(c) => c,
        _ => unreachable!(),
    }
}

fn registration() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "clientId": "client-1",
        "clientSecret": "secret-1",
        "clientIdIssuedAt": 1_700_000_000,
        "clientSecretExpiresAt": 4_102_444_800i64, // 2100
    }))
}

fn token(access: &str, refresh: &str, expires_in: i64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "accessToken": access,
        "tokenType": "Bearer",
        "expiresIn": expires_in,
        "refreshToken": refresh,
    }))
}

fn aws_error(status: u16, kind: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("x-amzn-errortype", kind)
        .set_body_json(json!({ "message": kind }))
}

fn role_credentials() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "roleCredentials": {
            "accessKeyId": "AKIAEXAMPLE",
            "secretAccessKey": "secret",
            "sessionToken": "session",
            "expiration": 4_102_444_800_000i64,
        }
    }))
}

fn body(request: &Request) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

/// Signs in with the device flow, the access token valid for `expires_in`.
async fn device_login(server: &MockServer, integration: &str, expires_in: i64) {
    Mock::given(method("POST"))
        .and(path("/client/register"))
        .respond_with(registration())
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
        .and(body_partial_json(
            json!({ "grantType": "urn:ietf:params:oauth:grant-type:device_code" }),
        ))
        .respond_with(token("a1", "r1", expires_in))
        .mount(server)
        .await;
    aws::sso::login(integration, &config(), Flow::DeviceCode, |_| {})
        .await
        .unwrap();
}

#[tokio::test]
async fn device_sign_in_reuses_the_client_registration() {
    let (_guard, server) = setup().await;
    device_login(&server, "device", 3600).await;
    aws::sso::login("device", &config(), Flow::DeviceCode, |prompt| {
        assert_eq!(prompt.user_code.as_deref(), Some("ABCD-EFGH"));
    })
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    let registers: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/client/register")
        .collect();
    assert_eq!(registers.len(), 1, "the second sign-in registers again");
    let registered = body(registers[0]);
    assert_eq!(registered["scopes"], json!(["sso:account:access"]));
    assert!(registered.get("grantTypes").is_none(), "{registered}");
    assert!(
        aws::sso::session("device").unwrap().unwrap().1,
        "refreshable"
    );
}

#[tokio::test]
async fn browser_sign_in_uses_pkce_and_a_loopback_redirect() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/client/register"))
        .respond_with(registration())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(
            json!({ "grantType": "authorization_code" }),
        ))
        .respond_with(token("a1", "r1", 3600))
        .expect(1)
        .mount(&server)
        .await;

    let browser = std::sync::Arc::new(std::sync::Mutex::new(None));
    let opened = browser.clone();
    let thread = std::sync::Arc::new(std::sync::Mutex::new(None));
    let started = thread.clone();
    aws::sso::login("browser", &config(), Flow::Browser, move |prompt| {
        assert!(prompt.user_code.is_none());
        let url = reqwest::Url::parse(&prompt.url).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        let redirect = reqwest::Url::parse(&query["redirect_uri"]).unwrap();
        let (state, challenge) = (query["state"].clone(), query["code_challenge"].clone());
        assert_eq!(url.path(), "/authorize");
        assert_eq!(query["scopes"], "sso:account:access");
        assert_eq!(query["code_challenge_method"], "S256");
        // The browser approves and Identity Center redirects back.
        *opened.lock().unwrap() = Some((query["redirect_uri"].clone(), challenge));
        *started.lock().unwrap() = Some(std::thread::spawn(move || {
            let mut s =
                std::net::TcpStream::connect(("127.0.0.1", redirect.port().unwrap())).unwrap();
            write!(
                s,
                "GET /oauth/callback?code=code-1&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            .unwrap();
            let mut reply = String::new();
            s.read_to_string(&mut reply).unwrap();
            reply
        }));
    })
    .await
    .unwrap();
    let reply = thread.lock().unwrap().take().unwrap().join().unwrap();
    assert!(reply.contains("Sign-in approved"), "{reply}");

    let (redirect_uri, challenge) = browser.lock().unwrap().clone().unwrap();
    let requests = server.received_requests().await.unwrap();
    let registered = body(
        requests
            .iter()
            .find(|r| r.url.path() == "/client/register")
            .unwrap(),
    );
    assert_eq!(
        registered["grantTypes"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        registered["redirectUris"],
        json!(["http://127.0.0.1/oauth/callback"])
    );
    assert_eq!(registered["issuerUrl"], START_URL);

    let exchanged = body(requests.iter().find(|r| r.url.path() == "/token").unwrap());
    assert_eq!(exchanged["code"], "code-1");
    assert_eq!(exchanged["redirectUri"], redirect_uri.as_str());
    let verifier = exchanged["codeVerifier"].as_str().unwrap();
    assert_eq!(omnifob_core::oauth::challenge(verifier), challenge);
}

#[tokio::test]
async fn concurrent_callers_refresh_an_expiring_session_once() {
    let (_guard, server) = setup().await;
    // Inside the 15-minute window: the next use refreshes.
    device_login(&server, "race", 300).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(
            json!({ "grantType": "refresh_token", "refreshToken": "r1" }),
        ))
        .respond_with(token("a2", "r2", 3600))
        .expect(1)
        .mount(&server)
        .await;
    // A second refresh would spend r1 again; Identity Center refuses that.
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, "InvalidGrantException"))
        .with_priority(10)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(header("x-amz-sso_bearer_token", "a2"))
        .respond_with(role_credentials())
        .expect(8)
        .mount(&server)
        .await;

    let config = config();
    let calls = (0..8).map(|_| aws::sso::credentials("race", &config, "111111111111", "Admin"));
    for result in futures_util::future::join_all(calls).await {
        let creds = result.unwrap();
        assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "AKIAEXAMPLE");
    }
}

#[tokio::test]
async fn a_refused_token_is_renewed_and_the_call_retried() {
    let (_guard, server) = setup().await;
    device_login(&server, "revoked", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(header("x-amz-sso_bearer_token", "a1"))
        .respond_with(aws_error(401, "UnauthorizedException"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(token("a2", "r2", 3600))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(header("x-amz-sso_bearer_token", "a2"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;

    aws::sso::credentials("revoked", &config(), "111111111111", "Admin")
        .await
        .unwrap();
}

#[tokio::test]
async fn an_ended_session_asks_for_sign_in_and_is_forgotten() {
    let (_guard, server) = setup().await;
    device_login(&server, "ended", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(aws_error(401, "UnauthorizedException"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, "InvalidGrantException"))
        .mount(&server)
        .await;

    let err = aws::sso::credentials("ended", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NeedsLogin { .. }), "{err}");
    let first = err.to_string();
    assert!(first.contains("no longer accepts"), "{first}");
    assert!(aws::sso::session("ended").unwrap().is_none());

    // Later calls find nothing stored, and still say why rather than "not
    // signed in".
    let again = aws::sso::credentials("ended", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert_eq!(again.to_string(), first);
    let integration = Integration::AwsSso(config());
    assert_eq!(
        providers::sign_in("ended", &integration).unwrap(),
        SignIn::SignedOut(SignedOutReason::Ended)
    );

    // A rename takes the note along; a sign-out the user asks for drops it.
    providers::rename_sign_in("ended", "renamed", &integration)
        .await
        .unwrap();
    assert!(providers::ended::get("ended").is_none());
    assert!(providers::ended::get("renamed").is_some());
    providers::logout("renamed", &integration).await.unwrap();
    let err = aws::sso::credentials("renamed", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(
        err.to_string().starts_with("not signed in to 'renamed'"),
        "{err}"
    );
}

#[tokio::test]
async fn a_new_sign_in_forgets_that_the_last_one_ended() {
    let (_guard, server) = setup().await;
    device_login(&server, "again", 3600).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, "InvalidGrantException"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(aws_error(401, "UnauthorizedException"))
        .mount(&server)
        .await;
    aws::sso::credentials("again", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(providers::ended::get("again").is_some());

    device_login(&server, "again", 3600).await;
    assert!(providers::ended::get("again").is_none());
}

#[tokio::test]
async fn a_server_error_during_renewal_keeps_the_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "outage", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(aws_error(401, "UnauthorizedException"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(500, "InternalServerException"))
        .mount(&server)
        .await;

    let err = aws::sso::credentials("outage", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Other(_)), "{err}");
    let message = format!("{err:#}");
    assert!(
        message.contains("could not renew the sign-in for 'outage'")
            && message.contains("InternalServerException: InternalServerException"),
        "{message}"
    );
    // One line, not the SDK's dump of the response.
    assert!(
        !message.contains("SdkBody") && !message.contains("headers"),
        "{message}"
    );

    // A command's endpoint passes it on as an outage, so SDKs ask again.
    let mut all = Config::default();
    all.integrations
        .insert("outage".into(), Integration::AwsSso(config()));
    let target = omnifob_core::Target::Aws {
        account_id: "111111111111".into(),
        account_name: "Dev".into(),
        role_name: "Admin".into(),
    };
    let profile = omnifob_core::Profile::new("outage", "dev", "Admin", target);
    let source = omnifob_core::provision::Source::new(all, profile);
    let answers = crate::support::container_answers(source, 1).await;
    assert_eq!(answers[0].0, 503, "{answers:?}");
    assert!(aws::sso::session("outage").unwrap().unwrap().1, "kept");
}

/// How Identity Center answers a refresh for a session that ended hours
/// ago, seen live: `InvalidRequestException` with no reason.
fn ended_session_error() -> ResponseTemplate {
    ResponseTemplate::new(400)
        .insert_header("x-amzn-errortype", "InvalidRequestException")
        .insert_header("x-amzn-requestid", "req-1")
        .set_body_json(json!({
            "error": "invalid_request",
            "error_description": "Invalid request",
            "location": null,
            "reason": null,
        }))
}

/// `InvalidRequestException` because of the portal's KMS key.
fn kms_error() -> ResponseTemplate {
    ResponseTemplate::new(400)
        .insert_header("x-amzn-errortype", "InvalidRequestException")
        .set_body_json(json!({
            "error": "invalid_request",
            "error_description": "The KMS key is disabled",
            "reason": "KMS_DisabledException",
        }))
}

#[tokio::test]
async fn a_renewal_answered_invalid_request_asks_for_sign_in() {
    let (_guard, server) = setup().await;
    device_login(&server, "ended", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(ended_session_error())
        .expect(1)
        .mount(&server)
        .await;

    let err = aws::sso::credentials("ended", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NeedsLogin { .. }), "{err}");
    let message = format!("{err:#}");
    assert!(
        message.contains("the IAM Identity Center session for 'ended' has ended"),
        "{message}"
    );
    assert!(aws::sso::session("ended").unwrap().is_none(), "forgotten");
}

#[tokio::test]
async fn a_renewal_refused_over_the_kms_key_keeps_the_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "kms", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(kms_error())
        .mount(&server)
        .await;

    let err = aws::sso::credentials("kms", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Other(_)), "{err}");
    let message = format!("{err:#}");
    assert!(
        message
            .contains("InvalidRequestException: The KMS key is disabled (KMS_DisabledException)"),
        "{message}"
    );
    assert!(aws::sso::session("kms").unwrap().is_some(), "kept");
}

#[tokio::test]
async fn an_expired_token_that_cannot_be_renewed_now_does_not_ask_for_sign_in() {
    let (_guard, server) = setup().await;
    device_login(&server, "offline", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(429, "SlowDownException"))
        .mount(&server)
        .await;

    let err = aws::sso::credentials("offline", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Other(_)), "{err}");
    assert!(aws::sso::session("offline").unwrap().is_some(), "kept");
}

#[tokio::test]
async fn an_unreachable_identity_center_keeps_the_session() {
    let (scratch, server) = setup().await;
    device_login(&server, "unreachable", 0).await;
    // Nothing listens on this port once the listener is dropped.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let _unreachable = scratch.switch_endpoints(Endpoints {
        aws: Some(url),
        ..Default::default()
    });

    let err = aws::sso::credentials("unreachable", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Other(_)), "{err}");
    let message = format!("{err:#}");
    assert!(
        message.contains("could not renew the sign-in for 'unreachable'")
            && message.contains("run `fob login unreachable` if this persists"),
        "{message}"
    );
    assert!(aws::sso::session("unreachable").unwrap().is_some(), "kept");
}

#[tokio::test]
async fn a_refused_renewal_keeps_using_a_token_still_valid() {
    let (_guard, server) = setup().await;
    // Inside the 15-minute window: the next use tries to renew.
    device_login(&server, "valid", 300).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, "InvalidGrantException"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(header("x-amz-sso_bearer_token", "a1"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;

    aws::sso::credentials("valid", &config(), "111111111111", "Admin")
        .await
        .unwrap();
    assert!(aws::sso::session("valid").unwrap().is_some(), "kept");
}

/// Identity Center refuses the client with `kind`: the session ends and the
/// next sign-in registers a new client instead of reusing the refused one.
async fn refused_client_is_registered_again(integration: &str, kind: &str) {
    let (_guard, server) = setup().await;
    device_login(&server, integration, 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, kind))
        .mount(&server)
        .await;

    let err = aws::sso::credentials(integration, &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NeedsLogin { .. }), "{err}");
    assert!(aws::sso::session(integration).unwrap().is_none());

    device_login(&server, integration, 3600).await;
    let registers = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/client/register")
        .count();
    assert_eq!(registers, 2, "the refused client was reused");
}

#[tokio::test]
async fn an_invalid_client_is_registered_again() {
    refused_client_is_registered_again("invalid-client", "InvalidClientException").await;
}

#[tokio::test]
async fn an_unauthorized_client_is_registered_again() {
    refused_client_is_registered_again("unauthorized-client", "UnauthorizedClientException").await;
}

#[tokio::test]
async fn discovery_lists_every_account_and_role() {
    let (_guard, server) = setup().await;
    device_login(&server, "discover", 3600).await;
    Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        // The largest page each API returns.
        .and(query_param("max_result", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accountList": [
                { "accountId": "111111111111", "accountName": "Prod" },
                { "accountId": "222222222222", "accountName": "Dev" },
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/assignment/roles"))
        .and(query_param("max_result", "100"))
        .respond_with(|r: &Request| {
            let account = r
                .url
                .query_pairs()
                .find(|(k, _)| k == "account_id")
                .unwrap()
                .1
                .into_owned();
            ResponseTemplate::new(200).set_body_json(json!({
                "roleList": [
                    { "roleName": "Admin", "accountId": account },
                    { "roleName": "ReadOnly", "accountId": account },
                ]
            }))
        })
        .mount(&server)
        .await;

    let profiles = aws::sso::discover("discover", &config()).await.unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "discover/dev/Admin",
            "discover/dev/ReadOnly",
            "discover/prod/Admin",
            "discover/prod/ReadOnly"
        ]
    );

    // A rule's profiles sit next to their account's roles.
    let mut ruled = config();
    ruled.chained.insert(
        "root".into(),
        toml::from_str("via_role = \"ReadOnly\"\nrole_name = \"root\"").unwrap(),
    );
    let profiles = aws::sso::discover("discover", &ruled).await.unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "discover/dev/Admin",
            "discover/dev/ReadOnly",
            "discover/dev/root",
            "discover/prod/Admin",
            "discover/prod/ReadOnly",
            "discover/prod/root"
        ]
    );
}

#[tokio::test]
async fn signing_out_ends_the_portal_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "logout", 3600).await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .and(header("x-amz-sso_bearer_token", "a1"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    assert!(aws::sso::end_session("logout", &config()).await.unwrap());
    assert!(aws::sso::logout("logout").unwrap());
    assert!(aws::sso::session("logout").unwrap().is_none());
}

#[tokio::test]
async fn signing_out_renews_an_expired_token_to_end_the_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "stale", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(
            json!({ "grantType": "refresh_token", "refreshToken": "r1" }),
        ))
        .respond_with(token("a2", "r2", 3600))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .and(header("x-amz-sso_bearer_token", "a2"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    assert!(aws::sso::end_session("stale", &config()).await.unwrap());
}

#[tokio::test]
async fn signing_out_reports_a_renewal_that_fails_for_now() {
    let (_guard, server) = setup().await;
    device_login(&server, "later", 0).await;
    // A request error the portal's KMS key causes, which its administrator
    // can fix and the SDK does not retry.
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(kms_error())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let err = aws::sso::end_session("later", &config()).await.unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("renewing the expired sign-in failed")
            && message.contains("ends on its own")
            && !message.contains("fob login"),
        "{message}"
    );
    assert!(aws::sso::session("later").unwrap().is_some(), "kept");
}

#[tokio::test]
async fn signing_out_of_an_ended_session_has_nothing_to_end() {
    let (_guard, server) = setup().await;
    device_login(&server, "gone", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(aws_error(400, "InvalidGrantException"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    assert!(!aws::sso::end_session("gone", &config()).await.unwrap());
}

#[tokio::test]
async fn a_new_assignment_is_retried_until_it_applies() {
    let (_guard, server) = setup().await;
    device_login(&server, "fresh", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(aws_error(403, "ForbiddenException"))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;

    aws::sso::credentials("fresh", &config(), "111111111111", "Admin")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_lasting_403_says_there_is_no_access() {
    let (_guard, server) = setup().await;
    device_login(&server, "denied", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(aws_error(403, "ForbiddenException"))
        .expect(3)
        .mount(&server)
        .await;

    let err = aws::sso::credentials("denied", &config(), "111111111111", "Admin")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("no access to Admin"), "{err}");
}

/// IAM Identity Center's answer when its network controls refuse a request.
fn network_controls_error(status: u16, kind: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("x-amzn-errortype", kind)
        .set_body_json(json!({
            "error": "access_denied",
            "reason": "NETWORK_CONTROLS_ACCESS_DENIED",
            "error_description": "Access denied by network controls",
        }))
}

#[tokio::test]
async fn a_renewal_refused_by_network_controls_keeps_the_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "offvpn", 0).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(network_controls_error(400, "AccessDeniedException"))
        .mount(&server)
        .await;

    let err = aws::sso::credentials("offvpn", &config(), "111111111111", "Admin")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Other(_)), "{err}");
    let message = format!("{err:#}");
    assert!(message.contains("network controls refused"), "{message}");
    assert!(aws::sso::session("offvpn").unwrap().is_some(), "kept");
}

#[tokio::test]
async fn a_portal_call_refused_by_network_controls_is_not_retried() {
    let (_guard, server) = setup().await;
    device_login(&server, "blocked", 3600).await;
    for (status, kind) in [(403, "ForbiddenException"), (401, "UnauthorizedException")] {
        let mock = Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .respond_with(network_controls_error(status, kind))
            .expect(1)
            .mount_as_scoped(&server)
            .await;

        let err = aws::sso::credentials("blocked", &config(), "111111111111", "Admin")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Other(_)), "{kind}: {err}");
        let message = format!("{err:#}");
        assert!(message.contains("network controls refused"), "{message}");
        assert!(
            aws::sso::session("blocked").unwrap().is_some(),
            "{kind}: kept"
        );
        drop(mock);
    }
}

#[tokio::test]
async fn the_aws_cli_endpoint_variables_reach_a_vpc_endpoint() {
    let (scratch, server) = setup().await;
    let _private = scratch.switch_endpoints(Endpoints::from_vars(|name| {
        matches!(name, "AWS_ENDPOINT_URL_SSO_OIDC" | "AWS_ENDPOINT_URL_SSO").then(|| server.uri())
    }));
    device_login(&server, "private", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;

    aws::sso::credentials("private", &config(), "111111111111", "Admin")
        .await
        .unwrap();
}

fn sts_credentials(action: &str, access_key: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<{action}Response xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><{action}Result><Credentials><AccessKeyId>{access_key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA:omnifob</AssumedRoleId><Arn>arn:aws:sts::222222222222:assumed-role/Deploy/omnifob</Arn></AssumedRoleUser></{action}Result><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></{action}Response>"#
        ))
}

#[tokio::test]
async fn chained_roles_send_the_mfa_code_and_duration() {
    let (_guard, server) = setup().await;
    device_login(&server, "chain", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=AssumeRole"))
        .and(body_string_contains(
            "SerialNumber=arn%3Aaws%3Aiam%3A%3A111111111111%3Amfa%2Fme",
        ))
        .and(body_string_contains("TokenCode=123456"))
        .and(body_string_contains("DurationSeconds=1800"))
        .respond_with(sts_credentials("AssumeRole", "ASIACHAINED"))
        .expect(1)
        .mount(&server)
        .await;

    let text = format!(
        r#"
        [integrations.chain]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        [integrations.chain.chained.prod]
        via_account_id = "111111111111"
        via_role = "Admin"
        role_name = "Deploy"
        accounts = ["222222222222"]
        mfa_serial = "arn:aws:iam::111111111111:mfa/me"
        duration = "30m"
        "#
    );
    let Integration::AwsSso(config) = Config::parse(&text)
        .unwrap()
        .integrations
        .remove("chain")
        .unwrap()
    else {
        unreachable!()
    };
    let creds = aws::sso::chained_credentials(
        "chain",
        &config,
        ("prod", "222222222222"),
        "chain/prod/Deploy",
        None,
    )
    .await
    .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIACHAINED");
    assert!(
        !creds.env.contains_key("AWS_REGION"),
        "no region configured"
    );

    let err = aws::sso::chained_credentials(
        "chain",
        &config,
        ("prod", "222222222222"),
        "chain/prod/Deploy",
        Some(jiff::SignedDuration::from_hours(2)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("1 hour"), "{err}");
}

#[tokio::test]
async fn an_agent_s_role_sessions_are_named_for_it_only_when_opted_in() {
    let server = MockServer::start().await;
    let context = Context::builder()
        .endpoints(Endpoints {
            aws: Some(server.uri()),
            ..Default::default()
        })
        .agent(Some(omnifob_core::Agent::default()));
    let _guard = Scratch::with("omnifob-aws-agent", context);
    device_login(&server, "chain", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let text = format!(
        r#"
        [integrations.chain]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        [integrations.chain.chained.prod]
        via_account_id = "111111111111"
        via_role = "Admin"
        role_name = "Deploy"
        accounts = ["222222222222"]
        [integrations.chain.chained.named]
        via_account_id = "111111111111"
        via_role = "Admin"
        role_name = "Named"
        accounts = ["222222222222"]
        session_name = "me"
        "#
    );
    let Integration::AwsSso(config) = Config::parse(&text)
        .unwrap()
        .integrations
        .remove("chain")
        .unwrap()
    else {
        unreachable!()
    };
    // Default (`mark: false`): plain `omnifob` session name.
    let unmarked = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("RoleSessionName=omnifob&"))
        .respond_with(sts_credentials("AssumeRole", "ASIAPLAIN"))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let creds = aws::sso::chained_credentials(
        "chain",
        &config,
        ("prod", "222222222222"),
        "chain/prod/Deploy",
        None,
    )
    .await
    .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAPLAIN");
    drop(unmarked);

    // Opt-in (`mark: true`): `omnifob-agent`, unless `session_name` is set.
    Context::current().set_agent_mark(true);
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("RoleSessionName=omnifob-agent"))
        .respond_with(sts_credentials("AssumeRole", "ASIAAGENT"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("RoleSessionName=me"))
        .respond_with(sts_credentials("AssumeRole", "ASIAME"))
        .expect(1)
        .mount(&server)
        .await;
    let creds = aws::sso::chained_credentials(
        "chain",
        &config,
        ("prod", "222222222222"),
        "chain/prod/Deploy",
        None,
    )
    .await
    .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAAGENT");
    let creds = aws::sso::chained_credentials(
        "chain",
        &config,
        ("named", "222222222222"),
        "chain/named/Named",
        None,
    )
    .await
    .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAME");
}

#[tokio::test]
async fn a_chained_rule_assumes_the_role_in_its_profile_account() {
    use omnifob_core::providers;
    use omnifob_core::{Profile, Target};

    let (_guard, server) = setup().await;
    device_login(&server, "rule", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(query_param("account_id", "333333333333"))
        .and(query_param("role_name", "pe"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=AssumeRole"))
        .and(body_string_contains(
            "RoleArn=arn%3Aaws%3Aiam%3A%3A333333333333%3Arole%2Fops%2Froot",
        ))
        .respond_with(sts_credentials("AssumeRole", "ASIARULE"))
        .expect(1)
        .mount(&server)
        .await;
    let config = Config::parse(&format!(
        r#"
        [integrations.rule]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        [integrations.rule.chained.root]
        via_role = "pe"
        role_name = "root"
        path = "/ops/"
        "#
    ))
    .unwrap();
    let profile = Profile::new(
        "rule",
        "stage",
        "root",
        Target::AwsChained {
            label: "root".into(),
            account_id: "333333333333".into(),
        },
    );
    let creds = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIARULE");
    assert_eq!(creds.env["AWS_ACCOUNT_ID"], "333333333333");
}

#[tokio::test]
async fn credentials_carry_the_account_id() {
    use omnifob_core::providers;
    use omnifob_core::{Profile, Target};

    let (_guard, server) = setup().await;
    device_login(&server, "acct", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=AssumeRole"))
        .respond_with(sts_credentials("AssumeRole", "ASIACHAINED"))
        .mount(&server)
        .await;
    let config = Config::parse(&format!(
        r#"
        [integrations.acct]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        [integrations.acct.chained.prod]
        via_account_id = "111111111111"
        via_role = "Admin"
        role_name = "Deploy"
        accounts = ["222222222222"]
        "#
    ))
    .unwrap();
    let role = Profile::new(
        "acct",
        "dev",
        "Admin",
        Target::Aws {
            account_id: "111111111111".into(),
            account_name: "Dev".into(),
            role_name: "Admin".into(),
        },
    );
    let chained = Profile::new(
        "acct",
        "prod",
        "Deploy",
        Target::AwsChained {
            label: "prod".into(),
            account_id: "222222222222".into(),
        },
    );

    let creds = providers::credentials(&config, &role, true, None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCOUNT_ID"], "111111111111");
    let creds = providers::credentials(&config, &chained, true, None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIACHAINED");
    assert_eq!(creds.env["AWS_ACCOUNT_ID"], "222222222222");
    // Cached credentials carry AWS_ACCOUNT_ID from when they were fetched.
    let cached = providers::credentials(&config, &chained, true, None)
        .await
        .unwrap();
    assert_eq!(cached.env["AWS_ACCESS_KEY_ID"], "ASIACHAINED");
    assert_eq!(cached.env["AWS_ACCOUNT_ID"], "222222222222");
    // The profile's own account wins over a `role_arn` edited since the
    // sync: fetched credentials carry the account the profile was synced with.
    let synced = Profile::new(
        "acct",
        "prod",
        "Deploy",
        Target::AwsChained {
            label: "prod".into(),
            account_id: "444444444444".into(),
        },
    );
    let creds = providers::credentials(&config, &synced, false, None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIACHAINED");
    assert_eq!(creds.env["AWS_ACCOUNT_ID"], "444444444444");
}

fn role_creds() -> omnifob_core::Credentials {
    let mut creds = omnifob_core::Credentials::default();
    for (k, v) in [
        ("AWS_ACCESS_KEY_ID", "ASIACONSOLE"),
        ("AWS_SECRET_ACCESS_KEY", "console-secret"),
        ("AWS_SESSION_TOKEN", "console-token"),
    ] {
        creds.env.insert(k.into(), v.into());
    }
    creds
}

fn console_request(
    session_duration: Option<jiff::SignedDuration>,
) -> aws::console::ConsoleRequest<'static> {
    aws::console::ConsoleRequest {
        partition: omnifob_core::providers::aws::partition::Partition::Aws,
        home_region: Some("eu-west-1"),
        region: Some("eu-west-1"),
        service: Some("ec2"),
        session_duration,
    }
}

/// The form fields of a request body.
fn form(request: &Request) -> HashMap<String, String> {
    let body = std::str::from_utf8(&request.body).unwrap();
    reqwest::Url::parse(&format!("http://form/?{body}"))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

#[tokio::test]
async fn console_sign_in_posts_the_credentials_in_a_form() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/federation"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-token" })),
        )
        .expect(2)
        .mount(&server)
        .await;

    let url = aws::console::console_url(&role_creds(), &console_request(None))
        .await
        .unwrap();
    let eight_hours = jiff::SignedDuration::from_hours(8);
    aws::console::console_url(&role_creds(), &console_request(Some(eight_hours)))
        .await
        .unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        // Nothing travels in the query string.
        assert_eq!(request.url.query(), None);
        let fields = form(request);
        assert_eq!(fields["Action"], "getSigninToken");
        let session: Value = serde_json::from_str(&fields["Session"]).unwrap();
        assert_eq!(
            session,
            json!({
                "sessionId": "ASIACONSOLE",
                "sessionKey": "console-secret",
                "sessionToken": "console-token",
            })
        );
    }
    // SessionDuration only when a length is asked for, in seconds.
    assert!(!form(&requests[0]).contains_key("SessionDuration"));
    assert_eq!(form(&requests[1])["SessionDuration"], "28800");

    // The sign-in URL keeps the real, regional sign-in host and opens the
    // service in the Region.
    let url = reqwest::Url::parse(&url).unwrap();
    assert_eq!(url.host_str(), Some("eu-west-1.signin.aws.amazon.com"));
    assert_eq!(url.path(), "/federation");
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["Action"], "login");
    assert_eq!(query["SigninToken"], "signin-token");
    assert_eq!(
        query["Destination"],
        "https://eu-west-1.console.aws.amazon.com/ec2/home?region=eu-west-1"
    );
    assert!(!url.as_str().contains("console-secret"));
}

#[tokio::test]
async fn a_refused_console_session_length_says_why_without_the_credentials() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(ResponseTemplate::new(400).set_body_string("<html>Bad Request</html>"))
        .mount(&server)
        .await;

    let twelve_hours = jiff::SignedDuration::from_hours(12);
    let error = aws::console::console_url(&role_creds(), &console_request(Some(twelve_hours)))
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("HTTP 400"), "{error}");
    assert!(error.contains("maximum session duration"), "{error}");
    for secret in ["ASIACONSOLE", "console-secret", "console-token"] {
        assert!(!error.contains(secret), "{error}");
    }

    // A length the endpoint never accepts is refused before any request.
    let thirteen_hours = jiff::SignedDuration::from_hours(13);
    let error = aws::console::console_url(&role_creds(), &console_request(Some(thirteen_hours)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("12 hours"), "{error}");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_console_gets_new_credentials_and_caches_them() {
    let (_guard, server) = setup().await;
    device_login(&server, "fresh", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .expect(2)
        .mount(&server)
        .await;

    let text = format!(
        "[integrations.fresh]\ntype = \"aws-sso\"\nstart_url = \"{START_URL}\"\nsso_region = \"eu-west-1\"\n"
    );
    let config = Config::parse(&text).unwrap();
    let profile = omnifob_core::Profile::new(
        "fresh",
        "prod",
        "Admin",
        omnifob_core::Target::Aws {
            account_id: "111111111111".into(),
            account_name: "prod".into(),
            role_name: "Admin".into(),
        },
    );
    use omnifob_core::providers;
    // The first call caches the credentials, the second reuses them.
    let cached = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    // The console bypasses the cache, and its credentials replace the cached.
    let console = providers::console_credentials(&config, &profile)
        .await
        .unwrap();
    assert!(console.issued_at > cached.issued_at);
    let reused = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    assert_eq!(reused.issued_at, console.issued_at);
}

/// A token as `GetWebIdentityToken` returns one, with the claims an
/// Identity Center role's token carries. The signature is not checked.
fn web_identity_jwt() -> String {
    use base64::Engine;
    let encode =
        |json: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.to_string());
    format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(json!({ "alg": "ES384", "kid": "k1" })),
        encode(json!({
            "iss": "https://abc123.tokens.sts.global.api.aws",
            "sub": XP_SUB,
            "aud": "omnifob",
            "https://sts.amazonaws.com/": { "identity_store_user_id": "user-1" },
        }))
    )
}

const XP_SUB: &str = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123456789abcdef";

fn web_identity_token() -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<GetWebIdentityTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetWebIdentityTokenResult><WebIdentityToken>{}</WebIdentityToken><Expiration>2100-01-01T00:00:00Z</Expiration></GetWebIdentityTokenResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></GetWebIdentityTokenResponse>"#,
            web_identity_jwt()
        ))
}

fn sts_error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("content-type", "text/xml")
        .set_body_string(format!(
            r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>{code}</Code><Message>{code} from STS</Message></Error><RequestId>1</RequestId></ErrorResponse>"#
        ))
}

/// A commercial portal with a GovCloud role, its token requested in
/// us-east-1 rather than the portal's Region.
fn cross_partition_config(integration: &str) -> Config {
    Config::parse(&format!(
        r#"
        [integrations.{integration}]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        [integrations.{integration}.cross_partition.gov]
        via_account_id = "111111111111"
        via_role = "Admin"
        role_arn = "arn:aws-us-gov:iam::222222222222:role/Audit"
        audience = "omnifob"
        region = "us-gov-west-1"
        source_region = "us-east-1"
        duration = "2h"
        "#
    ))
    .unwrap()
}

fn sso_config(config: &Config, integration: &str) -> AwsSsoConfig {
    match config.integration(integration).unwrap() {
        Integration::AwsSso(c) => c.clone(),
        _ => unreachable!(),
    }
}

fn cross_partition_profile(integration: &str) -> omnifob_core::Profile {
    omnifob_core::Profile::new(
        integration,
        "gov",
        "Audit",
        omnifob_core::Target::AwsCrossPartition {
            label: "gov".into(),
            account_id: "222222222222".into(),
        },
    )
}

/// Mounts the Identity Center role's credentials for a signed-in portal.
async fn mount_source_credentials(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .and(query_param("account_id", "111111111111"))
        .and(query_param("role_name", "Admin"))
        .respond_with(role_credentials())
        .mount(server)
        .await;
}

fn header_value<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.get(name).and_then(|v| v.to_str().ok())
}

#[tokio::test]
async fn cross_partition_roles_exchange_a_web_identity_token() {
    use omnifob_core::providers;

    let (_guard, server) = setup().await;
    device_login(&server, "xp", 3600).await;
    mount_source_credentials(&server).await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(web_identity_token())
        .expect(2)
        .mount(&server)
        .await;
    for (seconds, access_key) in [("7200", "ASIAGOV"), ("1800", "ASIAGOVTTL")] {
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
            .and(body_string_contains(format!("DurationSeconds={seconds}")))
            .respond_with(sts_credentials("AssumeRoleWithWebIdentity", access_key))
            .expect(1)
            .mount(&server)
            .await;
    }
    let config = cross_partition_config("xp");
    let profile = cross_partition_profile("xp");

    let creds = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAGOV");
    assert_eq!(creds.env["AWS_REGION"], "us-gov-west-1");
    assert_eq!(creds.env["AWS_DEFAULT_REGION"], "us-gov-west-1");
    assert_eq!(creds.env["AWS_ACCOUNT_ID"], "222222222222");

    let requests = server.received_requests().await.unwrap();
    let action = |name: &str| {
        requests
            .iter()
            .find(|r| form(r).get("Action").map(String::as_str) == Some(name))
            .unwrap_or_else(|| panic!("no {name} request"))
    };
    // One audience, the algorithm and a one-minute token, signed in the
    // source Region with the Identity Center role's key and session.
    let request = action("GetWebIdentityToken");
    let fields = form(request);
    assert_eq!(fields["Audience.member.1"], "omnifob");
    assert!(!fields.contains_key("Audience.member.2"), "{fields:?}");
    assert_eq!(fields["SigningAlgorithm"], "ES384");
    assert_eq!(fields["DurationSeconds"], "60");
    let authorization = header_value(request, "authorization").unwrap();
    assert!(
        authorization.contains("Credential=AKIAEXAMPLE/")
            && authorization.contains("/us-east-1/sts/aws4_request"),
        "{authorization}"
    );
    assert_eq!(
        header_value(request, "x-amz-security-token"),
        Some("session")
    );
    // The exchange carries the token, the role and the length, unsigned.
    let request = action("AssumeRoleWithWebIdentity");
    let fields = form(request);
    assert_eq!(fields["WebIdentityToken"], web_identity_jwt());
    assert_eq!(
        fields["RoleArn"],
        "arn:aws-us-gov:iam::222222222222:role/Audit"
    );
    assert_eq!(fields["RoleSessionName"], "omnifob");
    assert_eq!(fields["DurationSeconds"], "7200");
    assert_eq!(header_value(request, "authorization"), None);
    assert_eq!(header_value(request, "x-amz-security-token"), None);

    // Cached under the profile, like any other.
    let cached = store::get::<serde_json::Value>(&store::credentials_key(&profile.id))
        .unwrap()
        .unwrap();
    assert_eq!(cached["credentials"]["env"]["AWS_ACCESS_KEY_ID"], "ASIAGOV");
    assert!(
        !cached.to_string().contains(&web_identity_jwt()),
        "the token is never cached"
    );
    let again = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    assert_eq!(again.issued_at, creds.issued_at);

    // --ttl asks for another length and leaves the cache alone.
    let ttl = providers::credentials(
        &config,
        &profile,
        true,
        Some(jiff::SignedDuration::from_mins(30)),
    )
    .await
    .unwrap();
    assert_eq!(ttl.env["AWS_ACCESS_KEY_ID"], "ASIAGOVTTL");
    let again = providers::credentials(&config, &profile, true, None)
        .await
        .unwrap();
    assert_eq!(again.env["AWS_ACCESS_KEY_ID"], "ASIAGOV");
    // A length STS never accepts is refused before any call.
    for hours in [0, 13] {
        let error = providers::credentials(
            &config,
            &profile,
            true,
            Some(jiff::SignedDuration::from_hours(hours)),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("15 minutes to 12 hours"),
            "{error}"
        );
    }
}

/// Runs the flow once against what is mounted, and returns the error.
async fn cross_partition_error(config: &AwsSsoConfig, integration: &str) -> String {
    let error = aws::cross_partition::cross_partition_credentials(integration, config, "gov", None)
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(!error.contains(&web_identity_jwt()), "{error}");
    error
}

fn count(requests: &[Request], needle: &str) -> usize {
    requests
        .iter()
        .filter(|r| {
            r.url.path() == needle || std::str::from_utf8(&r.body).is_ok_and(|b| b.contains(needle))
        })
        .count()
}

#[tokio::test]
async fn refused_token_requests_say_who_has_to_act() {
    let (_guard, server) = setup().await;
    device_login(&server, "xp-token", 3600).await;
    let config = sso_config(&cross_partition_config("xp-token"), "xp-token");

    // The documented code, without the SDK model's `Exception` suffix.
    let cases = [
        (
            "OutboundWebIdentityFederationDisabled",
            "outbound identity federation is not enabled in the source account 111111111111",
        ),
        (
            "OutboundWebIdentityFederationDisabledException",
            "an administrator of that account must enable it",
        ),
        (
            "AccessDenied",
            "Admin in 111111111111 may not request a web identity token for the audience 'omnifob', signed with ES384, lasting 60 seconds",
        ),
    ];
    for (code, expected) in cases {
        server.reset().await;
        mount_source_credentials(&server).await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=GetWebIdentityToken"))
            .respond_with(sts_error(403, code))
            .expect(1)
            .mount(&server)
            .await;
        let error = cross_partition_error(&config, "xp-token").await;
        assert!(error.contains(expected), "{code}: {error}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(count(&requests, "AssumeRoleWithWebIdentity"), 0, "{code}");
    }
    let error = {
        server.reset().await;
        mount_source_credentials(&server).await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=GetWebIdentityToken"))
            .respond_with(sts_error(403, "AccessDenied"))
            .mount(&server)
            .await;
        cross_partition_error(&config, "xp-token").await
    };
    assert!(error.contains("sts:IdentityTokenAudience"), "{error}");

    // SessionDurationEscalation: retried once with new source credentials.
    server.reset().await;
    mount_source_credentials(&server).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(sts_error(403, "SessionDurationEscalationException"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(web_identity_token())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
        .respond_with(sts_credentials("AssumeRoleWithWebIdentity", "ASIAGOV"))
        .expect(1)
        .mount(&server)
        .await;
    let creds = aws::cross_partition::cross_partition_credentials("xp-token", &config, "gov", None)
        .await
        .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAGOV");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(count(&requests, "/federation/credentials"), 2);
    assert_eq!(count(&requests, "Action=GetWebIdentityToken"), 2);

    // Only once.
    server.reset().await;
    mount_source_credentials(&server).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(sts_error(403, "SessionDurationEscalation"))
        .expect(2)
        .mount(&server)
        .await;
    let error = cross_partition_error(&config, "xp-token").await;
    assert!(error.contains("expire sooner, even new ones"), "{error}");
}

#[tokio::test]
async fn refused_exchanges_show_the_tokens_claims() {
    let (_guard, server) = setup().await;
    device_login(&server, "xp-exchange", 3600).await;
    let config = sso_config(&cross_partition_config("xp-exchange"), "xp-exchange");
    let mount = |code: &'static str, times: Option<u64>| {
        let server = &server;
        async move {
            server.reset().await;
            mount_source_credentials(server).await;
            Mock::given(method("POST"))
                .and(body_string_contains("Action=GetWebIdentityToken"))
                .respond_with(web_identity_token())
                .mount(server)
                .await;
            let mut refused = Mock::given(method("POST"))
                .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
                .respond_with(sts_error(400, code))
                .with_priority(1);
            if let Some(times) = times {
                refused = refused.up_to_n_times(times);
            }
            refused.mount(server).await;
            Mock::given(method("POST"))
                .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
                .respond_with(sts_credentials("AssumeRoleWithWebIdentity", "ASIAGOV"))
                .mount(server)
                .await;
        }
    };

    // Refused by the destination: the values its administrator must match.
    for code in ["AccessDenied", "InvalidIdentityToken", "IDPRejectedClaim"] {
        mount(code, None).await;
        let error = cross_partition_error(&config, "xp-exchange").await;
        for expected in [
            "arn:aws-us-gov:iam::222222222222:role/Audit does not accept the web identity token from Admin in 111111111111",
            "an administrator of the destination account",
            "'omnifob' as a client ID",
            "iss https://abc123.tokens.sts.global.api.aws",
            &format!("sub {XP_SUB}"),
            "aud omnifob",
        ] {
            assert!(error.contains(expected), "{code}: {error}");
        }
        assert!(!error.contains("user-1"), "only iss, sub and aud: {error}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            count(&requests, "Action=AssumeRoleWithWebIdentity"),
            1,
            "{code}"
        );
    }

    // The SDK retries an unreachable issuer with the same token, up to
    // three attempts in all.
    mount("IDPCommunicationError", Some(1)).await;
    let creds =
        aws::cross_partition::cross_partition_credentials("xp-exchange", &config, "gov", None)
            .await
            .unwrap();
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAGOV");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(count(&requests, "Action=GetWebIdentityToken"), 1);
    assert_eq!(count(&requests, "Action=AssumeRoleWithWebIdentity"), 2);
    mount("IDPCommunicationError", None).await;
    let error = cross_partition_error(&config, "xp-exchange").await;
    assert!(
        error.contains("could not reach the source account's issuer"),
        "{error}"
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(count(&requests, "Action=GetWebIdentityToken"), 1);
    assert_eq!(count(&requests, "Action=AssumeRoleWithWebIdentity"), 3);

    // An expired token needs a new one: retried once, then given up. The
    // API reference spells the code `ExpiredToken`, the SDK model
    // `ExpiredTokenException`.
    for code in ["ExpiredToken", "ExpiredTokenException"] {
        mount(code, Some(1)).await;
        let creds =
            aws::cross_partition::cross_partition_credentials("xp-exchange", &config, "gov", None)
                .await
                .unwrap();
        assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "ASIAGOV");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(count(&requests, "Action=GetWebIdentityToken"), 2, "{code}");
        assert_eq!(
            count(&requests, "Action=AssumeRoleWithWebIdentity"),
            2,
            "{code}"
        );
        mount(code, None).await;
        let error = cross_partition_error(&config, "xp-exchange").await;
        assert!(
            error.contains("expired or not valid, twice")
                && error.contains("expire 60 seconds after issuing it"),
            "{code}: {error}"
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            count(&requests, "Action=AssumeRoleWithWebIdentity"),
            2,
            "{code}"
        );
    }

    // A length above the role's maximum.
    server.reset().await;
    mount_source_credentials(&server).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(web_identity_token())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("content-type", "text/xml")
                .set_body_string(r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>ValidationError</Code><Message>The requested DurationSeconds exceeds the MaxSessionDuration set for this role.</Message></Error><RequestId>1</RequestId></ErrorResponse>"#),
        )
        .mount(&server)
        .await;
    let error = cross_partition_error(&config, "xp-exchange").await;
    assert!(
        error.contains("does not allow sessions of 7200 seconds"),
        "{error}"
    );
}

#[tokio::test]
async fn cross_partition_profiles_check_in_the_destination_and_open_its_console() {
    use omnifob_core::providers;

    let (_guard, server) = setup().await;
    device_login(&server, "xp-check", 3600).await;
    mount_source_credentials(&server).await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetWebIdentityToken"))
        .respond_with(web_identity_token())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=AssumeRoleWithWebIdentity"))
        .respond_with(sts_credentials("AssumeRoleWithWebIdentity", "ASIAGOV"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=GetCallerIdentity"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws-us-gov:sts::222222222222:assumed-role/Audit/omnifob</Arn><UserId>AROA:omnifob</UserId><Account>222222222222</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></GetCallerIdentityResponse>"#),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-token" })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let config = cross_partition_config("xp-check");
    let profile = cross_partition_profile("xp-check");

    let checked = providers::check_profile(&config, &profile).await.unwrap();
    assert_eq!(
        checked,
        "acts as arn:aws-us-gov:sts::222222222222:assumed-role/Audit/omnifob"
    );
    let requests = server.received_requests().await.unwrap();
    let identity = requests
        .iter()
        .find(|r| {
            std::str::from_utf8(&r.body)
                .unwrap()
                .contains("GetCallerIdentity")
        })
        .unwrap();
    let authorization = header_value(identity, "authorization").unwrap();
    assert!(
        authorization.contains("Credential=ASIAGOV/")
            && authorization.contains("/us-gov-west-1/sts/aws4_request"),
        "{authorization}"
    );

    let options = providers::ConsoleOptions::default();
    let creds = providers::console_credentials(&config, &profile)
        .await
        .unwrap();
    let url = providers::console_url(&config, &profile, &creds, &options)
        .await
        .unwrap();
    let url = reqwest::Url::parse(&url).unwrap();
    assert_eq!(url.host_str(), Some("signin.amazonaws-us-gov.com"));
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query["Destination"],
        "https://console.amazonaws-us-gov.com/console/home?region=us-gov-west-1"
    );
    let federation = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.url.path() == "/federation")
        .unwrap();
    assert!(!form(&federation).contains_key("SessionDuration"));
}

/// Percent-encodes a policy document as IAM returns it.
fn iam_encoded(json: &str) -> String {
    json.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// An IAM `ListRoles` answer with `(path, name, trusted principal)` roles in
/// account 111111111111.
fn iam_roles(roles: &[(&str, &str, &str)]) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "text/xml")
        .set_body_string(iam_roles_body(roles))
}

/// The body of [`iam_roles`].
fn iam_roles_body(roles: &[(&str, &str, &str)]) -> String {
    let members: String = roles
        .iter()
        .map(|(path, name, principal)| {
            let trust = iam_encoded(&format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{principal},"Action":"sts:AssumeRole"}}]}}"#
            ));
            format!(
                "<member><Path>{path}</Path><RoleName>{name}</RoleName><RoleId>AROA{name}</RoleId>\
                 <Arn>arn:aws:iam::111111111111:role{path}{name}</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>\
                 <AssumeRolePolicyDocument>{trust}</AssumeRolePolicyDocument></member>"
            )
        })
        .collect();
    format!(
        r#"<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles>{members}</Roles></ListRolesResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></ListRolesResponse>"#
    )
}

#[tokio::test]
async fn discovery_finds_roles_the_permission_set_may_assume_in_its_account() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, server) = setup().await;
    device_login(&server, "find", 3600).await;
    // The second search uses the credentials the first cached.
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .expect(1)
        .mount(&server)
        .await;
    let sso = "/aws-reserved/sso.amazonaws.com/eu-west-1/";
    let source = format!("arn:aws:iam::111111111111:role{sso}AWSReservedSSO_pe_0123456789abcdef");
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    let by_source = format!(r#"{{"AWS":"{source}"}}"#);
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .and(body_string_contains("MaxItems=1000"))
        .respond_with(iam_roles(&[
            (sso, "AWSReservedSSO_pe_0123456789abcdef", root),
            ("/", "admin-root", root),
            ("/ops/", "deployer", &by_source),
            ("/", "developer", root),
            ("/", "lambda", r#"{"Service":"lambda.amazonaws.com"}"#),
            (
                "/",
                "partner",
                r#"{"AWS":"arn:aws:iam::999999999999:root"}"#,
            ),
        ]))
        .expect(2)
        .mount(&server)
        .await;
    // The simulator allows two of the three roles the account trusts, and
    // is never asked about the others.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .and(body_string_contains("AWSReservedSSO_pe_0123456789abcdef"))
        .respond_with(|r: &Request| {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            assert!(!body.contains("lambda") && !body.contains("partner"), "{body}");
            // Several resources: one result for the action, with the
            // statement's pattern and the strictest decision, and the
            // answer for each role in ResourceSpecificResults, as IAM gives.
            let specific = |role: &str, decision: &str| {
                format!(
                    "<member><EvalResourceName>arn:aws:iam::111111111111:role{role}</EvalResourceName>\
                     <EvalResourceDecision>{decision}</EvalResourceDecision></member>"
                )
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::${{Account}}:${{RelativeId}}</EvalResourceName><EvalDecision>implicitDeny</EvalDecision><ResourceSpecificResults>{}{}{}</ResourceSpecificResults></member></EvaluationResults></SimulatePrincipalPolicyResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></SimulatePrincipalPolicyResponse>"#,
                    specific("/admin-root", "allowed"),
                    specific("/ops/deployer", "allowed"),
                    specific("/developer", "implicitDeny"),
                ))
        })
        .expect(2)
        .mount(&server)
        .await;

    let source = Source {
        account_id: "111111111111".into(),
        segment: "dev".into(),
        via_role: "pe".into(),
        profile_id: "find/dev/pe".into(),
    };
    discover("find", &config(), vec![source.clone()])
        .await
        .unwrap();
    let discovery = discover("find", &config(), vec![source]).await.unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| {
            (
                f.label.as_str(),
                f.role.role_arn.as_str(),
                f.role.via_role.as_str(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "dev-admin-root",
                "arn:aws:iam::111111111111:role/admin-root",
                "pe"
            ),
            (
                "dev-deployer",
                "arn:aws:iam::111111111111:role/ops/deployer",
                "pe"
            ),
        ]
    );
}

#[tokio::test]
async fn discovery_skips_a_permission_set_iam_refuses() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, server) = setup().await;
    device_login(&server, "refused", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "text/xml")
                .set_body_string(
                    r#"<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not allowed</Message></Error><RequestId>1</RequestId></ErrorResponse>"#,
                ),
        )
        .mount(&server)
        .await;
    let discovery = discover(
        "refused",
        &config(),
        vec![Source {
            account_id: "111111111111".into(),
            segment: "dev".into(),
            via_role: "ReadOnly".into(),
            profile_id: "refused/dev/ReadOnly".into(),
        }],
    )
    .await
    .unwrap();
    assert!(discovery.found.is_empty());
    assert_eq!(
        discovery.skipped[0].reason,
        "the permission set may not call iam:ListRoles"
    );
}

#[tokio::test]
async fn discovery_lists_an_account_once_and_keeps_one_table_per_role() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, server) = setup().await;
    device_login(&server, "once", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let sso = "/aws-reserved/sso.amazonaws.com/";
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    // IAM throttles the first call; it is tried again.
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(ResponseTemplate::new(400).set_body_string(
            r#"<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error></ErrorResponse>"#,
        ))
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let roles = iam_roles_body(&[
        // Another permission set whose name starts like `pe`'s.
        (sso, "AWSReservedSSO_pe_ReadOnly_0123456789abcdef", root),
        (sso, "AWSReservedSSO_pe_0123456789abcdef", root),
        (sso, "AWSReservedSSO_ops_0123456789abcdef", root),
        ("/", "admin-root", root),
    ]);
    // A role whose trust policy is not readable is left out, not the account.
    let body = roles.replace(
        "</Roles>",
        "<member><Path>/</Path><RoleName>broken</RoleName><RoleId>AROAX</RoleId>\
         <Arn>arn:aws:iam::111111111111:role/broken</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>\
         <AssumeRolePolicyDocument>%zz</AssumeRolePolicyDocument></member></Roles>",
    );
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(|r: &Request| {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            // The source is the permission set's own role, not the other.
            assert!(!body.contains("ReadOnly"), "{body}");
            ResponseTemplate::new(200).set_body_string(
                r#"<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::111111111111:role/admin-root</EvalResourceName><EvalDecision>allowed</EvalDecision></member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>"#,
            )
        })
        .expect(2)
        .mount(&server)
        .await;

    let source = |via_role: &str| Source {
        account_id: "111111111111".into(),
        segment: "dev".into(),
        via_role: via_role.into(),
        profile_id: format!("once/dev/{via_role}"),
    };
    let discovery = discover("once", &config(), vec![source("pe"), source("ops")])
        .await
        .unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    assert_eq!(discovery.found.len(), 1, "{:?}", discovery.found);
    let found = &discovery.found[0];
    assert_eq!(found.label, "dev-admin-root");
    // The first permission set by name, whichever search ended first.
    assert_eq!(found.role.via_role, "ops");
    assert_eq!(found.also_via, ["pe"]);
    assert_eq!(discovery.unreadable.len(), 1);
    assert!(
        discovery.unreadable[0].starts_with("arn:aws:iam::111111111111:role/broken"),
        "{:?}",
        discovery.unreadable
    );
}

/// Each permission set's own credentials, so IAM mocks can tell them apart:
/// the access key is `AKIA` and the permission set's name in capitals.
async fn credentials_per_permission_set(server: &MockServer, names: &[&str]) {
    for name in names {
        Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .and(query_param("role_name", *name))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roleCredentials": {
                    "accessKeyId": format!("AKIA{}", name.to_uppercase()),
                    "secretAccessKey": "secret",
                    "sessionToken": "session",
                    "expiration": 4_102_444_800_000i64,
                }
            })))
            .mount(server)
            .await;
    }
}

/// IAM's answer to a call the credentials may not make.
fn iam_denied() -> ResponseTemplate {
    ResponseTemplate::new(403).set_body_string(
        r#"<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not allowed</Message></Error></ErrorResponse>"#,
    )
}

/// A simulation that allows `admin-root`.
fn admin_root_allowed() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_string(
        r#"<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::111111111111:role/admin-root</EvalResourceName><EvalDecision>allowed</EvalDecision></member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>"#,
    )
}

/// The `ListRoles` answer for two permission sets and `admin-root`.
fn two_permission_sets(first: &str, second: &str) -> ResponseTemplate {
    let sso = "/aws-reserved/sso.amazonaws.com/";
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    iam_roles(&[
        (
            sso,
            &format!("AWSReservedSSO_{first}_0123456789abcdef"),
            root,
        ),
        (
            sso,
            &format!("AWSReservedSSO_{second}_0123456789abcdef"),
            root,
        ),
        ("/", "admin-root", root),
    ])
}

fn in_dev(via_role: &str) -> omnifob_core::providers::aws::discover::Source {
    omnifob_core::providers::aws::discover::Source {
        account_id: "111111111111".into(),
        segment: "dev".into(),
        via_role: via_role.into(),
        profile_id: format!("dev/{via_role}"),
    }
}

#[tokio::test]
async fn discovery_simulates_with_its_own_credentials_when_the_lister_may_not() {
    use omnifob_core::providers::aws::discover::discover;
    use wiremock::matchers::header_regex;

    let (_guard, server) = setup().await;
    device_login(&server, "own", 3600).await;
    credentials_per_permission_set(&server, &["Audit", "PowerUser"]).await;
    // Audit, first by name, lists the roles but may not simulate; PowerUser
    // may simulate itself.
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .and(header_regex("authorization", "Credential=AKIAAUDIT/"))
        .respond_with(two_permission_sets("Audit", "PowerUser"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .and(header_regex("authorization", "Credential=AKIAAUDIT/"))
        .respond_with(iam_denied())
        .expect(2)
        .mount(&server)
        .await;
    // Nor may it read its policies, for an estimate.
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListAttachedRolePolicies"))
        .respond_with(iam_denied())
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .and(body_string_contains("AWSReservedSSO_PowerUser_"))
        .and(header_regex("authorization", "Credential=AKIAPOWERUSER/"))
        .respond_with(admin_root_allowed())
        .expect(1)
        .mount(&server)
        .await;

    let discovery = discover("own", &config(), vec![in_dev("Audit"), in_dev("PowerUser")])
        .await
        .unwrap();
    assert_eq!(discovery.found.len(), 1, "{:?}", discovery.found);
    assert_eq!(discovery.found[0].role.via_role, "PowerUser");
    assert_eq!(discovery.skipped.len(), 1, "{:?}", discovery.skipped);
    assert_eq!(discovery.skipped[0].source.via_role, "Audit");
    assert_eq!(
        discovery.skipped[0].reason,
        "the permission set may not call iam:SimulatePrincipalPolicy, nor read its policies; 1 \
         role(s) trust it (pass --trust-only to list them)"
    );
}

#[tokio::test]
async fn discovery_simulates_a_permission_set_that_may_not_list_roles() {
    use omnifob_core::providers::aws::discover::discover;
    use wiremock::matchers::header_regex;

    let (_guard, server) = setup().await;
    device_login(&server, "lister", 3600).await;
    credentials_per_permission_set(&server, &["Developer", "PowerUser"]).await;
    // Developer, first by name, may not list roles; PowerUser lists them and
    // simulates both.
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .and(header_regex("authorization", "Credential=AKIADEVELOPER/"))
        .respond_with(iam_denied())
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .and(header_regex("authorization", "Credential=AKIAPOWERUSER/"))
        .respond_with(two_permission_sets("Developer", "PowerUser"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .and(header_regex("authorization", "Credential=AKIAPOWERUSER/"))
        .respond_with(admin_root_allowed())
        .expect(2)
        .mount(&server)
        .await;

    let discovery = discover(
        "lister",
        &config(),
        vec![in_dev("Developer"), in_dev("PowerUser")],
    )
    .await
    .unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    assert_eq!(discovery.found.len(), 1, "{:?}", discovery.found);
    assert_eq!(discovery.found[0].role.via_role, "Developer");
    assert_eq!(discovery.found[0].also_via, ["PowerUser"]);
}

#[tokio::test]
async fn discovery_trusts_a_role_that_names_the_permission_set_and_notes_missing_context() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, server) = setup().await;
    device_login(&server, "context", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let sso = "/aws-reserved/sso.amazonaws.com/";
    let source = format!("arn:aws:iam::111111111111:role{sso}AWSReservedSSO_pe_0123456789abcdef");
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    let by_source = format!(r#"{{"AWS":"{source}"}}"#);
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(iam_roles(&[
            (sso, "AWSReservedSSO_pe_0123456789abcdef", root),
            ("/", "deployer", &by_source),
            ("/", "guarded", &by_source),
            ("/", "plain", root),
            ("/", "tagged", root),
        ]))
        .mount(&server)
        .await;
    let response = |results: &str| {
        ResponseTemplate::new(200).set_body_string(format!(
            r#"<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName>{results}</member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>"#
        ))
    };
    let specific = |role: &str, extra: &str| {
        format!(
            "<member><EvalResourceName>arn:aws:iam::111111111111:role/{role}</EvalResourceName>\
             <EvalResourceDecision>implicitDeny</EvalResourceDecision>{extra}</member>"
        )
    };
    // The source's own policies allow none of them; the simulator is given
    // what fob knows of the request.
    let batch = response(&format!(
        "<EvalResourceName>arn:aws:iam::${{Account}}:${{RelativeId}}</EvalResourceName>\
         <EvalDecision>implicitDeny</EvalDecision><ResourceSpecificResults>{}{}{}{}</ResourceSpecificResults>",
        specific("deployer", ""),
        specific("guarded", ""),
        specific("plain", ""),
        specific(
            "tagged",
            "<MissingContextValues><member>aws:PrincipalTag/team</member></MissingContextValues>"
        ),
    ));
    let context = form_urlencoded::Serializer::new(String::new())
        .append_pair("ContextEntries.member.1.ContextKeyName", "aws:PrincipalArn")
        .append_pair("ContextEntries.member.1.ContextKeyType", "string")
        .append_pair("ContextEntries.member.1.ContextKeyValues.member.1", &source)
        .append_pair(
            "ContextEntries.member.2.ContextKeyName",
            "aws:PrincipalAccount",
        )
        .append_pair(
            "ContextEntries.member.3.ContextKeyValues.member.1",
            "AssumedRole",
        )
        .finish();
    let pairs: Vec<String> = context.split('&').map(str::to_string).collect();
    Mock::given(method("POST"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .and(body_string_contains("ResourceArns.member.2"))
        .and(move |r: &Request| {
            let body = String::from_utf8_lossy(&r.body);
            pairs.iter().all(|p| body.contains(p.as_str()))
        })
        .respond_with(batch)
        .expect(1)
        .mount(&server)
        .await;
    // Asked alone, the roles that name the source's role: SCPs allow
    // `deployer`, and refuse `guarded`.
    let alone = |role: &'static str, organizations: &str| {
        let matcher = move |r: &Request| {
            let body = String::from_utf8_lossy(&r.body);
            !body.contains("ResourceArns.member.2") && body.contains(&format!("role%2F{role}"))
        };
        let answer = response(&format!(
            "<EvalResourceName>arn:aws:iam::111111111111:role/{role}</EvalResourceName>\
             <EvalDecision>implicitDeny</EvalDecision><OrganizationsDecisionDetail>\
             <AllowedByOrganizations>{organizations}</AllowedByOrganizations></OrganizationsDecisionDetail>\
             <ResourceSpecificResults>{}</ResourceSpecificResults>",
            specific(role, "")
        ));
        Mock::given(method("POST"))
            .and(body_string_contains("Action=SimulatePrincipalPolicy"))
            .and(matcher)
            .respond_with(answer)
            .expect(1)
    };
    alone("deployer", "true").mount(&server).await;
    alone("guarded", "false").mount(&server).await;

    let discovery = discover(
        "context",
        &config(),
        vec![Source {
            account_id: "111111111111".into(),
            segment: "dev".into(),
            via_role: "pe".into(),
            profile_id: "context/dev/pe".into(),
        }],
    )
    .await
    .unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| (f.label.as_str(), f.conditions.clone()))
        .collect();
    assert_eq!(
        found,
        [
            ("dev-deployer", Vec::new()),
            (
                "dev-tagged",
                vec![
                    "the permission set's policies check aws:PrincipalTag/team, which the \
                     simulator was not given"
                        .to_string()
                ]
            ),
        ]
    );
}

/// A simulation that allows every role it is asked about.
fn allow_all(request: &Request) -> ResponseTemplate {
    let results: String = form_urlencoded::parse(&request.body)
        .filter(|(k, _)| k.starts_with("ResourceArns.member."))
        .map(|(_, arn)| {
            format!(
                "<member><EvalResourceName>{arn}</EvalResourceName>\
                 <EvalResourceDecision>allowed</EvalResourceDecision></member>"
            )
        })
        .collect();
    ResponseTemplate::new(200).set_body_string(format!(
        r#"<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::${{Account}}:${{RelativeId}}</EvalResourceName><EvalDecision>allowed</EvalDecision><ResourceSpecificResults>{results}</ResourceSpecificResults></member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>"#
    ))
}

#[tokio::test]
async fn discovery_finds_roles_in_another_account_that_trust_the_permission_set() {
    use omnifob_core::providers::aws::discover::{Source, discover};
    use wiremock::matchers::header_regex;

    let (_guard, server) = setup().await;
    device_login(&server, "cross", 3600).await;
    for (account, key) in [("111111111111", "AKIAHUB"), ("222222222222", "AKIASPOKE")] {
        Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .and(query_param("account_id", account))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roleCredentials": {
                    "accessKeyId": key,
                    "secretAccessKey": "secret",
                    "sessionToken": "session",
                    "expiration": 4_102_444_800_000i64,
                }
            })))
            .mount(&server)
            .await;
    }
    let sso = "/aws-reserved/sso.amazonaws.com/";
    let hub_root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    let spoke_root = r#"{"AWS":"arn:aws:iam::222222222222:root"}"#;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .and(header_regex("authorization", "Credential=AKIAHUB/"))
        .respond_with(iam_roles(&[(
            sso,
            "AWSReservedSSO_ops_0123456789abcdef",
            hub_root,
        )]))
        .expect(1)
        .mount(&server)
        .await;
    // The spoke's `deploy` trusts the hub account; `local`, its own.
    let spoke = iam_roles_body(&[
        (sso, "AWSReservedSSO_ops_0123456789abcdef", spoke_root),
        ("/", "deploy", hub_root),
        ("/", "local", spoke_root),
    ])
    .replace(
        "<Arn>arn:aws:iam::111111111111:",
        "<Arn>arn:aws:iam::222222222222:",
    );
    Mock::given(method("POST"))
        .and(body_string_contains("Action=ListRoles"))
        .and(header_regex("authorization", "Credential=AKIASPOKE/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(spoke))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(allow_all)
        .expect(2)
        .mount(&server)
        .await;

    let source = |account: &str, segment: &str| Source {
        account_id: account.into(),
        segment: segment.into(),
        via_role: "ops".into(),
        profile_id: format!("cross/{segment}/ops"),
    };
    let discovery = discover(
        "cross",
        &config(),
        vec![
            source("111111111111", "hub"),
            source("222222222222", "spoke"),
        ],
    )
    .await
    .unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| {
            (
                f.label.as_str(),
                f.role.via_account_id.as_str(),
                f.role.role_arn.as_str(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "hub-spoke-deploy",
                "111111111111",
                "arn:aws:iam::222222222222:role/deploy"
            ),
            (
                "spoke-local",
                "222222222222",
                "arn:aws:iam::222222222222:role/local"
            ),
        ]
    );
}

#[tokio::test]
async fn discovery_without_a_sign_in_asks_for_one() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, _server) = setup().await;
    let error = discover(
        "signed-out",
        &config(),
        vec![Source {
            account_id: "111111111111".into(),
            segment: "dev".into(),
            via_role: "pe".into(),
            profile_id: "signed-out/dev/pe".into(),
        }],
    )
    .await
    .unwrap_err();
    assert!(matches!(error, Error::NeedsLogin { .. }), "{error:?}");
}

/// When nobody may call the simulator, the permission set's own policies
/// are read instead, and what they allow is an estimate; when those cannot
/// be read either, the roles that trust it are skipped, or listed with
/// `trust_only`.
#[tokio::test]
async fn discovery_estimates_from_policies_when_the_simulator_is_refused() {
    use omnifob_core::providers::aws::discover::{Basis, Options, Origin, Source, discover_from};

    let (_guard, server) = setup().await;
    device_login(&server, "guess", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let sso = "/aws-reserved/sso.amazonaws.com/";
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(iam_roles(&[
            (sso, "AWSReservedSSO_ro_0123456789abcdef", root),
            ("/", "admin-root", root),
            ("/", "billing", root),
        ]))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(iam_denied())
        .mount(&server)
        .await;
    let source = Source {
        account_id: "111111111111".into(),
        segment: "dev".into(),
        via_role: "ro".into(),
        profile_id: "guess/dev/ro".into(),
    };
    let config = config();
    let origin = Origin::Sso(&config);
    let run = |trust_only| {
        discover_from(
            "guess",
            &origin,
            vec![source.clone()],
            Options { trust_only },
        )
    };

    // The policies cannot be read: skipped, with the way out.
    let policies = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListAttachedRolePolicies"))
        .respond_with(iam_denied())
        .mount_as_scoped(&server)
        .await;
    let discovery = run(false).await.unwrap();
    assert!(discovery.found.is_empty());
    assert!(
        discovery.skipped[0].reason.contains("--trust-only"),
        "{:?}",
        discovery.skipped
    );
    let discovery = run(true).await.unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    assert_eq!(discovery.found.len(), 2);
    assert!(discovery.found.iter().all(|f| f.basis == Basis::TrustOnly));
    drop(policies);

    // One attached policy allows assuming `admin-*`; an inline one denies
    // nothing.
    let attached = "arn:aws:iam::111111111111:policy/assume-admin";
    let xml = |body: String| {
        ResponseTemplate::new(200)
            .insert_header("content-type", "text/xml")
            .set_body_string(body)
    };
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListAttachedRolePolicies"))
        .and(body_string_contains("RoleName=AWSReservedSSO_ro_0123456789abcdef"))
        .respond_with(xml(format!(
            "<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies><member><PolicyName>assume-admin</PolicyName><PolicyArn>{attached}</PolicyArn></member></AttachedPolicies></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>"
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetPolicy&"))
        .respond_with(xml(
            "<GetPolicyResponse><GetPolicyResult><Policy><DefaultVersionId>v2</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>".into(),
        ))
        .mount(&server)
        .await;
    let document = iam_encoded(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111111111111:role/admin-*"}]}"#,
    );
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetPolicyVersion"))
        .and(body_string_contains("VersionId=v2"))
        .respond_with(xml(format!(
            "<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><Document>{document}</Document></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>"
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRolePolicies"))
        .respond_with(xml(
            "<ListRolePoliciesResponse><ListRolePoliciesResult><IsTruncated>false</IsTruncated><PolicyNames/></ListRolePoliciesResult></ListRolePoliciesResponse>".into(),
        ))
        .mount(&server)
        .await;
    let discovery = run(false).await.unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| (f.label.as_str(), f.basis))
        .collect();
    assert_eq!(found, [("dev-admin-root", Basis::Estimated)]);
    assert!(
        discovery.found[0]
            .conditions
            .iter()
            .any(|c| c.contains("SCPs")),
        "{:?}",
        discovery.found[0].conditions
    );
}

/// Under `[agent] max_ttl`, an Identity Center role's credentials, whose
/// length the permission set sets, are shortened with
/// `GetScopedCredentials`; a refusal names the permission it needs.
#[tokio::test]
async fn agents_get_a_shorter_copy_of_a_long_session() {
    let (_guard, server) = setup().await;
    device_login(&server, "scope", 3600).await;
    let config = Config::parse(&format!(
        r#"
        [integrations.scope]
        type = "aws-sso"
        start_url = "{START_URL}"
        sso_region = "eu-west-1"
        "#
    ))
    .unwrap();
    let profile = Profile::new(
        "scope",
        "dev",
        "Admin",
        Target::Aws {
            account_id: "111111111111".into(),
            account_name: "Dev".into(),
            role_name: "Admin".into(),
        },
    );
    // Valid until 2100: far longer than the cap.
    let long = Credentials {
        env: [
            ("AWS_ACCESS_KEY_ID", "ASIALONG"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_SESSION_TOKEN", "t"),
            ("AWS_REGION", "eu-west-1"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        expires_at: Some("2100-01-01T00:00:00Z".parse().unwrap()),
        ..Default::default()
    };
    let max = jiff::SignedDuration::from_mins(30);
    let refused = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(sts_error(403, "AccessDenied"))
        .mount_as_scoped(&server)
        .await;
    use omnifob_core::{Credentials, Profile, Target, providers};
    use wiremock::matchers::header_regex;
    let err = providers::scope_aws_credentials(
        &config,
        &profile,
        long.clone(),
        Some(max),
        &[],
        "fob exec (agent)",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("sts:GetScopedCredentials"), "{err}");
    drop(refused);
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .and(body_string_contains("DurationSeconds=1800"))
        .and(body_string_contains("ScopedSessionDescription=fob"))
        .and(header_regex("authorization", "Credential=ASIALONG/"))
        .respond_with(sts_credentials("GetScopedCredentials", "ASIASCOPED"))
        .expect(1)
        .mount(&server)
        .await;
    let scoped = providers::scope_aws_credentials(
        &config,
        &profile,
        long.clone(),
        Some(max),
        &[],
        "fob exec (agent)",
    )
    .await
    .unwrap();
    assert_eq!(scoped.env["AWS_ACCESS_KEY_ID"], "ASIASCOPED");
    assert_eq!(scoped.env["AWS_REGION"], "eu-west-1");
    // Credentials that end within the cap are left alone when no policy is requested.
    let short = Credentials {
        expires_at: Some(jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10)),
        ..long.clone()
    };
    let same =
        providers::scope_aws_credentials(&config, &profile, short.clone(), Some(max), &[], "x")
            .await
            .unwrap();
    assert_eq!(same.env["AWS_ACCESS_KEY_ID"], "ASIALONG");

    // Scope-down policy applies even when credentials already fit within max_ttl,
    // layers sequentially, and includes the canonical policy digest in ScopedSessionDescription.
    let policy_a =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;
    let policy_b = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}"#;
    let digest_a = omnifob_core::config::aws_policy_short_digest(policy_a);
    let digest_b = omnifob_core::config::aws_policy_short_digest(policy_b);
    let _m1 = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .and(body_string_contains("Policy="))
        .and(body_string_contains(format!("sha256%3A{digest_a}")))
        .and(header_regex("authorization", "Credential=ASIALONG/"))
        .respond_with(sts_credentials("GetScopedCredentials", "ASIAPOLICY1"))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let _m2 = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .and(body_string_contains("Policy="))
        .and(body_string_contains(format!("sha256%3A{digest_b}")))
        .and(header_regex("authorization", "Credential=ASIAPOLICY1/"))
        .respond_with(sts_credentials("GetScopedCredentials", "ASIAPOLICY2"))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let layered = providers::scope_aws_credentials(
        &config,
        &profile,
        short.clone(),
        Some(max),
        &[policy_a, policy_b],
        "fob exec",
    )
    .await
    .unwrap();
    assert_eq!(layered.env["AWS_ACCESS_KEY_ID"], "ASIAPOLICY2");

    // PackedPolicyTooLarge, MalformedPolicyDocument, depth-exceeded AccessDenied,
    // and InvalidSubjectCredentials get accurate messages and classifications.
    drop(_m1);
    drop(_m2);
    let _packed = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(sts_error(400, "PackedPolicyTooLarge"))
        .mount_as_scoped(&server)
        .await;
    let err = providers::scope_aws_credentials(
        &config,
        &profile,
        long.clone(),
        None,
        &[policy_a],
        "fob exec",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("packed policy is too large"), "{err}");
    drop(_packed);
    let _malformed = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(sts_error(400, "MalformedPolicyDocument"))
        .mount_as_scoped(&server)
        .await;
    let err = providers::scope_aws_credentials(
        &config,
        &profile,
        long.clone(),
        None,
        &[policy_a],
        "fob exec",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("malformed"), "{err}");
    drop(_malformed);
    let _depth = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(ResponseTemplate::new(403).set_body_string(
            "<ErrorResponse><Error><Code>AccessDenied</Code>\
             <Message>Session already has the maximum number of scope down policies</Message>\
             </Error></ErrorResponse>",
        ))
        .mount_as_scoped(&server)
        .await;
    let err = providers::scope_aws_credentials(
        &config,
        &profile,
        long.clone(),
        None,
        &[policy_a],
        "fob exec",
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("at most three scope-down policy layers"),
        "{err}"
    );
    drop(_depth);
    let _rejected = Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .respond_with(sts_error(400, "InvalidSubjectCredentials"))
        .mount_as_scoped(&server)
        .await;
    let err =
        providers::scope_aws_credentials(&config, &profile, long, None, &[policy_a], "fob exec")
            .await
            .unwrap_err();
    assert!(providers::is_credentials_rejected(&err), "{err}");
}

/// The portal's account and role lists are followed through `nextToken`.
#[tokio::test]
async fn discovery_follows_the_portals_pages() {
    let (_guard, server) = setup().await;
    device_login(&server, "paged", 3600).await;
    Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .and(query_param("next_token", "accounts-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accountList": [{ "accountId": "222222222222", "accountName": "Dev" }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/assignment/accounts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accountList": [{ "accountId": "111111111111", "accountName": "Prod" }],
            "nextToken": "accounts-2",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/assignment/roles"))
        .respond_with(|r: &Request| {
            let query: HashMap<String, String> = r.url.query_pairs().into_owned().collect();
            let account = &query["account_id"];
            let body = match query.get("next_token").map(String::as_str) {
                None => json!({
                    "roleList": [{ "roleName": "Admin", "accountId": account }],
                    "nextToken": format!("roles-{account}"),
                }),
                Some(_) => json!({
                    "roleList": [{ "roleName": "ReadOnly", "accountId": account }],
                }),
            };
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    let profiles = aws::sso::discover("paged", &config()).await.unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "paged/dev/Admin",
            "paged/dev/ReadOnly",
            "paged/prod/Admin",
            "paged/prod/ReadOnly"
        ]
    );
}

/// A portal whose pages lead back to one already read fails the discovery.
/// The SDK would take the repeated token for the end of the list, and the
/// accounts after it would seem gone.
#[tokio::test]
async fn a_portal_listing_that_does_not_advance_fails() {
    for (listing, name) in [("accounts", "stuck-accounts"), ("roles", "stuck-roles")] {
        let (_guard, server) = setup().await;
        device_login(&server, name, 3600).await;
        let page = |stuck: bool, key: &str, entry: Value| {
            let mut body = json!({ key: [entry] });
            if stuck {
                body["nextToken"] = json!("secret-page");
            }
            ResponseTemplate::new(200).set_body_json(body)
        };
        let account = json!({ "accountId": "111111111111", "accountName": "Prod" });
        let role = json!({ "roleName": "Admin", "accountId": "111111111111" });
        for (at, key, entry) in [
            ("accounts", "accountList", account),
            ("roles", "roleList", role),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/assignment/{at}")))
                .respond_with(page(at == listing, key, entry))
                .mount(&server)
                .await;
        }
        let error = aws::sso::discover(name, &config()).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("did not finish"), "{listing}: {error}");
        assert!(!error.contains("secret-page"), "{error}");
    }
}

/// The simulator takes at most 100 resources a call, so 150 candidate
/// roles are asked about in two calls, and an allowed role in the second
/// is found.
#[tokio::test]
async fn discovery_asks_the_simulator_100_roles_at_a_time() {
    use omnifob_core::providers::aws::discover::{Source, discover};

    let (_guard, server) = setup().await;
    device_login(&server, "chunks", 3600).await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let root = r#"{"AWS":"arn:aws:iam::111111111111:root"}"#;
    let names: Vec<String> = (0..150).map(|i| format!("role-{i:03}")).collect();
    let sso = "/aws-reserved/sso.amazonaws.com/eu-west-1/";
    let mut roles: Vec<(&str, &str, &str)> =
        vec![(sso, "AWSReservedSSO_pe_0123456789abcdef", root)];
    roles.extend(names.iter().map(|n| ("/", n.as_str(), root)));
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(iam_roles(&roles))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(|r: &Request| {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            let asked: Vec<String> = body
                .split('&')
                .filter(|p| p.starts_with("ResourceArns.member."))
                .map(|p| p.rsplit("%2F").next().unwrap().to_string())
                .collect();
            assert!(asked.len() <= 100, "{} resources in one call", asked.len());
            let results: String = asked
                .iter()
                .map(|name| {
                    let decision = if name == "role-142" { "allowed" } else { "implicitDeny" };
                    format!(
                        "<member><EvalResourceName>arn:aws:iam::111111111111:role/{name}</EvalResourceName>\
                         <EvalResourceDecision>{decision}</EvalResourceDecision></member>"
                    )
                })
                .collect();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>*</EvalResourceName><EvalDecision>implicitDeny</EvalDecision><ResourceSpecificResults>{results}</ResourceSpecificResults></member></EvaluationResults></SimulatePrincipalPolicyResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></SimulatePrincipalPolicyResponse>"#
                ))
        })
        .expect(2)
        .mount(&server)
        .await;
    let source = Source {
        account_id: "111111111111".into(),
        segment: "dev".into(),
        via_role: "pe".into(),
        profile_id: "chunks/dev/pe".into(),
    };
    let discovery = discover("chunks", &config(), vec![source]).await.unwrap();
    assert!(discovery.skipped.is_empty(), "{:?}", discovery.skipped);
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| f.role.role_arn.as_str())
        .collect();
    assert_eq!(found, ["arn:aws:iam::111111111111:role/role-142"]);
}

/// A renewal that takes longer than another command waits: that one never
/// spends the refresh token too. It uses the token while it is valid, and
/// otherwise says to try again, which then works.
#[tokio::test]
async fn a_caller_that_cannot_wait_for_a_renewal_does_not_renew() {
    use omnifob_core::{Code, classify};
    use std::time::Duration;
    for (name, expires_in) in [("slow-valid", 300), ("slow-expired", -10)] {
        let (guard, server) = setup().await;
        device_login(&server, name, expires_in).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_partial_json(json!({ "grantType": "refresh_token" })))
            .respond_with(token("a2", "r2", 3600).set_delay(Duration::from_millis(1500)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/federation/credentials"))
            .respond_with(role_credentials())
            .mount(&server)
            .await;
        let config = config();
        let call = || aws::sso::credentials(name, &config, "111111111111", "Admin");
        let impatient = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let result = {
                let context = Context::builder()
                    .state_dir(&guard.state)
                    .keychain(guard.context.shared_keychain().unwrap())
                    .endpoints(guard.context.endpoints().clone())
                    .lock_timeout(Duration::from_millis(100))
                    .build();
                context.scope(call()).await
            };
            (result, std::time::Instant::now())
        };
        let patient = async { (call().await, std::time::Instant::now()) };
        let ((first, renewed), (second, gave_up)) = tokio::join!(patient, impatient);
        first.unwrap();
        assert!(gave_up < renewed, "{name}");
        if expires_in > 0 {
            second.unwrap();
        } else {
            let error = anyhow::Error::from(second.unwrap_err());
            assert_eq!(classify(&error).0, Code::Busy, "{error:#}");
        }
        call().await.unwrap();
        let stored = store::get::<serde_json::Value>(&format!("aws-sso/{name}/token"));
        assert_eq!(stored.unwrap().unwrap()["refresh_token"], "r2");
        server.verify().await;
    }
}

/// Signing out waits for a renewal under way, which would otherwise store
/// the session again.
#[tokio::test]
async fn signing_out_during_a_renewal_stays_signed_out() {
    use std::time::Duration;
    let (_guard, server) = setup().await;
    device_login(&server, "leaving", 300).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_partial_json(json!({ "grantType": "refresh_token" })))
        .respond_with(token("a2", "r2", 3600).set_delay(Duration::from_millis(500)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/federation/credentials"))
        .respond_with(role_credentials())
        .mount(&server)
        .await;
    let config = config();
    let integration = omnifob_core::Integration::AwsSso(config.clone());
    let logout = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        omnifob_core::providers::logout("leaving", &integration).await
    };
    let renewal = aws::sso::credentials("leaving", &config, "111111111111", "Admin");
    let (_, existed) = tokio::join!(renewal, logout);
    assert!(existed.unwrap());
    assert!(
        store::get::<serde_json::Value>("aws-sso/leaving/token")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn signing_out_and_renaming_need_the_sign_in_to_themselves() {
    let (guard, server) = setup().await;
    device_login(&server, "held", 3600).await;
    let integration = omnifob_core::Integration::AwsSso(config());
    let logout = omnifob_core::providers::logout("held", &integration);
    guard.refused_while_held("held", &server, logout).await;
    for (old, new) in [("held", "other"), ("held", "a-name-before")] {
        let rename = omnifob_core::providers::rename_sign_in(old, new, &integration);
        guard.refused_while_held("held", &server, rename).await;
    }
    assert!(
        aws::sso::credentials("held", &config(), "1", "x")
            .await
            .is_err()
    );
    assert!(
        store::get::<serde_json::Value>("aws-sso/held/token")
            .unwrap()
            .is_some()
    );
}
