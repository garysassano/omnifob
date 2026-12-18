//! Google sign-in, renewal, discovery and impersonation against a mock of
//! Google's OAuth, Resource Manager and IAM Credentials APIs. Secrets go to
//! an in-memory store, never the keychain.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::support::Scratch;
use base64::Engine;
use omnifob_core::config::{Config, GcpConfig, Integration};
use omnifob_core::providers::gcp;
use omnifob_core::provision::Source;
use omnifob_core::{Endpoints, Error, Target};
use serde_json::json;
use wiremock::matchers::{
    body_partial_json, body_string_contains, header, method, path, query_param,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup() -> (Scratch, MockServer) {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        google: Some(server.uri()),
        ..Default::default()
    };
    (Scratch::new("omnifob-gcp-test", endpoints), server)
}

fn gcp_config(extra: &str) -> GcpConfig {
    let text = format!(
        r#"
        [integrations.g]
        type = "gcp"
        {extra}

        [integrations.g.service_accounts.deploy]
        email = "deploy@proj-b.iam.gserviceaccount.com"
        lifetime = "2h"
        delegates = ["hop@proj-a.iam.gserviceaccount.com"]
        "#
    );
    match Config::parse(&text)
        .unwrap()
        .integrations
        .remove("g")
        .unwrap()
    {
        Integration::Gcp(c) => c,
        _ => unreachable!(),
    }
}

fn id_token(email: &str) -> String {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(json!({ "email": email, "sub": "1" }).to_string());
    format!("h.{payload}.s")
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url_pairs(std::str::from_utf8(body).unwrap())
}

fn url_pairs(query: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{query}"))
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

async fn mock_code_exchange(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-1",
            "expires_in": 3599,
            "refresh_token": "refresh-1",
            "id_token": id_token("me@example.com"),
            "scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform",
            "token_type": "Bearer",
        })))
        .mount(server)
        .await;
}

/// Signs in through the browser flow, answering the consent page the way a
/// browser would; returns the authorize URL's query.
async fn browser_login(
    server: &MockServer,
    integration: &str,
    config: &GcpConfig,
) -> HashMap<String, String> {
    mock_code_exchange(server).await;
    let opened = std::sync::Arc::new(std::sync::Mutex::new(None));
    let seen = opened.clone();
    let browser = std::sync::Arc::new(std::sync::Mutex::new(None));
    let started = browser.clone();
    let email = gcp::login(
        integration,
        config,
        true,
        move |url| {
            let url = reqwest::Url::parse(url).unwrap();
            let query = url_pairs(url.query().unwrap());
            let redirect = reqwest::Url::parse(&query["redirect_uri"]).unwrap();
            let state = query["state"].clone();
            *seen.lock().unwrap() = Some(query);
            *started.lock().unwrap() = Some(std::thread::spawn(move || {
                let mut s =
                    std::net::TcpStream::connect(("127.0.0.1", redirect.port().unwrap())).unwrap();
                write!(
                    s,
                    "GET /?state={state}&code=code-1&scope=x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                )
                .unwrap();
                let mut reply = String::new();
                s.read_to_string(&mut reply).unwrap();
                reply
            }));
        },
        || unreachable!("the browser flow pastes nothing"),
    )
    .await
    .unwrap();
    assert_eq!(email, "me@example.com");
    // Joined, so a failed assertion in the browser's thread fails the test.
    let reply = browser.lock().unwrap().take().unwrap().join().unwrap();
    assert!(reply.contains("Sign-in approved"), "{reply}");
    assert!(reply.contains("the sign-in to Google"), "{reply}");
    opened.lock().unwrap().take().unwrap()
}

#[tokio::test]
async fn browser_sign_in_follows_gcloud() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    let query = browser_login(&server, "g", &config).await;
    assert_eq!(query["client_id"], "32555940559.apps.googleusercontent.com");
    assert!(query["redirect_uri"].starts_with("http://localhost:"));
    assert!(query["redirect_uri"].ends_with('/'));
    assert_eq!(query["access_type"], "offline");

    let requests = server.received_requests().await.unwrap();
    let exchanged = form(&requests.last().unwrap().body);
    assert_eq!(exchanged["code"], "code-1");
    assert_eq!(exchanged["redirect_uri"], query["redirect_uri"]);
    assert_eq!(exchanged["client_secret"], "ZmssLNjJy2998hD4CTg2ejr2");
    assert_eq!(
        omnifob_core::oauth::challenge(&exchanged["code_verifier"]),
        query["code_challenge"]
    );
    assert!(gcp::is_signed_in("g").unwrap());
    assert_eq!(
        gcp::account("g").unwrap().as_deref(),
        Some("me@example.com")
    );
    let integration = Integration::Gcp(config.clone());
    let snapshot = omnifob_core::providers::snapshot("g", &integration).unwrap();
    assert_eq!(snapshot.sign_in, omnifob_core::providers::SignIn::Token);
    assert_eq!(snapshot.account.as_deref(), Some("me@example.com"));
    // `fob login` keeps the sign-in only for the client it was made with.
    assert!(gcp::session_matches("g", &config).unwrap());
    let own_client = gcp_config(
        r#"client_id = "mine.apps.googleusercontent.com"
        client_secret = "s""#,
    );
    assert!(!gcp::session_matches("g", &own_client).unwrap());
}

#[tokio::test]
async fn a_rejected_access_token_is_renewed_once() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    // Revoked early: still within its lifetime, but Google refuses it.
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(header("authorization", "Bearer user-access-1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(header("authorization", "Bearer user-access-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-a" }],
        })))
        .expect(1)
        .mount(&server)
        .await;
    let profiles = gcp::discover("g", &config).await.unwrap();
    assert_eq!(profiles[0].id, "g/proj-a/user");
}

#[tokio::test]
async fn sign_in_from_another_device_pastes_the_code() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    mock_code_exchange(&server).await;
    let shown = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen = shown.clone();
    gcp::login(
        "remote",
        &config,
        false,
        move |url| *seen.lock().unwrap() = url.to_string(),
        || Ok(" pasted-code \n".to_string()),
    )
    .await
    .unwrap();
    let url = reqwest::Url::parse(&shown.lock().unwrap()).unwrap();
    let query = url_pairs(url.query().unwrap());
    assert_eq!(
        query["redirect_uri"],
        "https://sdk.cloud.google.com/authcode.html"
    );
    assert_eq!(query["prompt"], "consent");
    assert_eq!(query["token_usage"], "remote");
    let requests = server.received_requests().await.unwrap();
    let exchanged = form(&requests.last().unwrap().body);
    assert_eq!(exchanged["code"], "pasted-code");
    assert_eq!(
        exchanged["redirect_uri"],
        "https://sdk.cloud.google.com/authcode.html"
    );

    // Google's code page serves only its own clients.
    let own = gcp_config(
        r#"client_id = "mine.apps.googleusercontent.com"
        client_secret = "s""#,
    );
    let err = gcp::login("own", &own, false, |_| {}, || Ok("c".into()))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("client_id"), "{err}");
}

#[tokio::test]
async fn discovery_lists_projects_across_pages_and_service_accounts() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(query_param("pageToken", "p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-a", "name": "Project A" }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(header("authorization", "Bearer user-access-1"))
        .and(query_param("filter", "lifecycleState:ACTIVE"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-c", "name": "C" }],
            "nextPageToken": "p2",
        })))
        .mount(&server)
        .await;

    let profiles = gcp::discover("g", &config).await.unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["g/proj-a/user", "g/proj-c/user", "g/deploy/deploy"]);
    assert_eq!(
        profiles[0].target,
        Target::Gcp {
            project_id: "proj-a".into(),
            project_name: "Project A".into()
        }
    );
    assert_eq!(
        profiles[2].target,
        Target::GcpServiceAccount {
            label: "deploy".into(),
            project_id: Some("proj-b".into())
        }
    );

    // Listed projects skip the API.
    let listed = config_with_projects();
    let profiles = gcp::discover("g", &listed).await.unwrap();
    assert_eq!(profiles[0].id, "g/only-this/user");

    // A service account labelled like a project, named `user`, would take
    // the account's own profile there.
    let clash = gcp_config(
        "projects = [\"only-this\"]\n[integrations.g.service_accounts.only-this]\nemail = \"user@proj-b.iam.gserviceaccount.com\"",
    );
    let error = gcp::discover("g", &clash).await.unwrap_err().to_string();
    assert!(
        error.contains("the service account 'only-this' of 'g' would be g/only-this/user"),
        "{error}"
    );
}

/// Page tokens that lead back to a page already read are an error, not an
/// endless listing nor a shorter one, and stay out of the message. A project
/// on two pages is listed once, and an empty last page ends the listing.
#[tokio::test]
async fn a_project_listing_ends_or_fails() {
    for (last, finishes) in [("", true), ("secret-a", false)] {
        let (_guard, server) = setup().await;
        let config = gcp_config("");
        browser_login(&server, "g", &config).await;
        for (token, projects, next) in [
            (None, json!([{ "projectId": "proj-a" }]), "secret-a"),
            (
                Some("secret-a"),
                json!([{ "projectId": "proj-a" }, { "projectId": "proj-b" }]),
                "secret-b",
            ),
            (Some("secret-b"), json!([]), last),
        ] {
            let mut mock = Mock::given(method("GET")).and(path("/v1/projects"));
            mock = match token {
                Some(token) => mock.and(query_param("pageToken", token)),
                None => mock,
            };
            let page = json!({ "projects": projects, "nextPageToken": next });
            mock.respond_with(ResponseTemplate::new(200).set_body_json(page))
                .with_priority(if token.is_some() { 1 } else { 2 })
                .expect(1)
                .mount(&server)
                .await;
        }
        let found = gcp::discover("g", &config).await;
        if finishes {
            let ids: Vec<_> = found.unwrap().into_iter().map(|p| p.id).collect();
            assert_eq!(ids, ["g/proj-a/user", "g/proj-b/user", "g/deploy/deploy"]);
        } else {
            let error = format!("{:#}", found.unwrap_err());
            assert!(error.contains("listing projects did not finish"), "{error}");
            assert!(!error.contains("secret"), "{error}");
        }
    }
}

/// An answer far larger than a token's is not read to its end.
#[tokio::test]
async fn an_oversized_token_answer_is_refused() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    let padded =
        json!({ "access_token": "user-access-2", "expires_in": 3599, "x": "x".repeat(1 << 20) });
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(padded))
        .mount(&server)
        .await;
    let error = gcp::check("g", &config).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("larger than 1 MiB"), "{error}");
    assert!(gcp::account("g").unwrap().is_some(), "kept");
}

fn config_with_projects() -> GcpConfig {
    gcp_config(r#"projects = ["only-this"]"#)
}

#[tokio::test]
async fn credentials_carry_a_token_and_the_project() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=refresh-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;
    let creds = gcp::user_credentials("g", &config, "proj-a").await.unwrap();
    assert_eq!(creds.env["CLOUDSDK_AUTH_ACCESS_TOKEN"], "user-access-2");
    assert_eq!(creds.env["GOOGLE_OAUTH_ACCESS_TOKEN"], "user-access-2");
    assert_eq!(creds.env["CLOUDSDK_CORE_PROJECT"], "proj-a");
    assert_eq!(creds.env["GOOGLE_CLOUD_PROJECT"], "proj-a");
    assert!(creds.expires_at.is_some());

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken",
        ))
        .and(header("authorization", "Bearer user-access-2"))
        .and(body_partial_json(json!({
            "lifetime": "7200s",
            "delegates": ["projects/-/serviceAccounts/hop@proj-a.iam.gserviceaccount.com"],
            "scope": [
                "https://www.googleapis.com/auth/cloud-platform",
                "https://www.googleapis.com/auth/userinfo.email",
            ],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "sa-token",
            "expireTime": "2100-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let sa = gcp::service_account_credentials("g", &config, "deploy", None)
        .await
        .unwrap();
    assert_eq!(sa.env["CLOUDSDK_AUTH_ACCESS_TOKEN"], "sa-token");
    assert_eq!(sa.env["CLOUDSDK_CORE_PROJECT"], "proj-b");
    assert_eq!(sa.expires_at, Some("2100-01-01T00:00:00Z".parse().unwrap()));

    let err = gcp::service_account_credentials(
        "g",
        &config,
        "deploy",
        Some(jiff::SignedDuration::from_hours(13)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("12 hours"), "{err}");
}

#[tokio::test]
async fn token_info_sends_the_token_in_the_body_not_the_url() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/tokeninfo"))
        .and(body_string_contains("access_token=sa-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "email": "deploy@proj-b.iam.gserviceaccount.com",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let creds = omnifob_core::Credentials {
        env: [("CLOUDSDK_AUTH_ACCESS_TOKEN".into(), "sa-token".into())].into(),
        ..Default::default()
    };
    let said = gcp::check_token(&creds).await.unwrap();
    assert_eq!(said, "acts as deploy@proj-b.iam.gserviceaccount.com");
    for request in server.received_requests().await.unwrap() {
        assert!(request.url.query().is_none(), "{}", request.url);
    }
}

#[tokio::test]
async fn impersonation_refused_names_the_role_it_needs() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": { "code": 403, "status": "PERMISSION_DENIED" }
        })))
        .mount(&server)
        .await;
    let err = gcp::service_account_credentials("g", &config, "deploy", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Token Creator"), "{err}");
}

#[tokio::test]
async fn session_control_asks_for_a_new_sign_in() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "reauth related error (invalid_rapt)",
            "error_subtype": "invalid_rapt",
        })))
        .mount(&server)
        .await;
    match gcp::user_credentials("g", &config, "proj-a").await {
        Err(Error::NeedsLogin { reason, .. }) => {
            assert!(reason.contains("session control"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    // The ended sign-in is forgotten, so `fob status` stops counting it.
    assert!(!gcp::is_signed_in("g").unwrap());
}

#[tokio::test]
async fn logout_revokes_the_refresh_token() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .and(body_string_contains("token=refresh-1"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    assert!(gcp::end_session("g").await.unwrap());
    assert!(gcp::logout("g").unwrap());
    assert!(!gcp::is_signed_in("g").unwrap());
    assert!(!gcp::end_session("g").await.unwrap());
}

#[test]
fn config_checks() {
    let bad = |text: &str| format!("{:#}", Config::parse(text).unwrap_err());
    assert!(
        bad(r#"
            [integrations.g]
            type = "gcp"
            client_id = "x"
            "#)
        .contains("client_secret")
    );
    assert!(
        bad(r#"
            [integrations.g]
            type = "gcp"
            [integrations.g.service_accounts.x]
            email = "x@p.iam.gserviceaccount.com"
            lifetime = "13h"
            "#)
        .contains("12h")
    );
}

fn id_token_until(exp: i64) -> String {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        json!({ "email": "me@example.com", "iss": "https://accounts.google.com", "exp": exp })
            .to_string(),
    );
    format!("h.{payload}.s")
}

#[tokio::test]
async fn the_id_token_comes_from_renewal_and_is_reused_while_it_lasts() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    let exp = jiff::Timestamp::now().as_second() + 3600;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
            "id_token": id_token_until(exp),
        })))
        .expect(1)
        .mount(&server)
        .await;
    // The sign-in's ID token has no expiry, so it is renewed once.
    let (token, expires) = gcp::id_token("g", &config).await.unwrap();
    assert_eq!(token, id_token_until(exp));
    assert_eq!(expires.as_second(), exp);
    let (again, _) = gcp::id_token("g", &config).await.unwrap();
    assert_eq!(again, token);
}

#[tokio::test]
async fn the_adc_endpoint_hands_the_libraries_the_profiles_token() {
    let (_guard, server) = setup().await;
    let text = r#"
        [integrations.g]
        type = "gcp"
        projects = ["proj-a"]
    "#;
    let config = Config::parse(text).unwrap();
    let Integration::Gcp(gcp_config) = config.integration("g").unwrap().clone() else {
        unreachable!()
    };
    browser_login(&server, "g", &gcp_config).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=refresh-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let profile = omnifob_core::Profile::new(
        "g",
        "proj-a",
        "user",
        Target::Gcp {
            project_id: "proj-a".into(),
            project_name: "A".into(),
        },
    );
    let mut provision =
        omnifob_core::provision::gcp_adc_endpoint(Source::new(config, profile).into())
            .await
            .unwrap();
    let file = std::path::PathBuf::from(&provision.set[0].1);
    assert_eq!(provision.set[0].0, "GOOGLE_APPLICATION_CREDENTIALS");
    let adc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(adc["type"], "external_account_authorized_user");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let token_url = adc["token_url"].as_str().unwrap().to_string();
    let secret = adc["refresh_token"].as_str().unwrap().to_string();
    assert!(token_url.starts_with("http://127.0.0.1:"), "{token_url}");
    let task = provision.tasks.remove(0);
    let http = reqwest::Client::new();
    // As google-auth refreshes `external_account_authorized_user`.
    let refresh = |token: String| {
        http.post(&token_url)
            .basic_auth("omnifob", Some("omnifob"))
            .form(&[("grant_type", "refresh_token"), ("refresh_token", &token)])
            .send()
    };
    let (wrong, good) = tokio::select! {
        () = task => unreachable!(),
        out = async {
            let wrong = refresh("guess".into()).await.unwrap().status();
            let good: serde_json::Value =
                refresh(secret.clone()).await.unwrap().json().await.unwrap();
            (wrong, good)
        } => out,
    };
    assert_eq!(wrong, 400);
    assert_eq!(good["access_token"], "user-access-2");
    assert!(good["expires_in"].as_i64().unwrap() > 3000);
    drop(provision);
    assert!(!file.exists(), "the ADC file goes with the command");
}

/// An outage at Google is passed on as one, and keeps the sign-in for the
/// request that follows it. Only a sign-in Google ended is `invalid_grant`,
/// which google-auth takes as final.
#[tokio::test]
async fn the_adc_endpoint_tells_an_outage_from_an_ended_sign_in() {
    let (_guard, server) = setup().await;
    let gcp_config = gcp_config("");
    browser_login(&server, "g", &gcp_config).await;
    let mut config = Config::default();
    config
        .integrations
        .insert("g".into(), Integration::Gcp(gcp_config));
    let busy = || ResponseTemplate::new(503).set_body_json(json!({ "error": "invalid_grant" }));
    let ended = json!({ "error": "invalid_grant", "error_description": "revoked" });
    let renewed = json!({ "access_token": "user-access-2", "expires_in": 3599 });
    for (priority, times, answer) in [
        // The first try and its three retries.
        (1, 4, busy()),
        (2, 4, ResponseTemplate::new(429)),
        (
            3,
            1,
            ResponseTemplate::new(200).set_body_string("user-access-2"),
        ),
        (4, 1, ResponseTemplate::new(200).set_body_json(renewed)),
        (5, 1, ResponseTemplate::new(400).set_body_json(ended)),
    ] {
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(answer)
            .up_to_n_times(times)
            .with_priority(priority)
            .expect(times)
            .mount(&server)
            .await;
    }
    for (project, status, error, signed_in) in [
        ("p1", 503, Some("temporarily_unavailable"), true),
        ("p2", 503, Some("temporarily_unavailable"), true),
        ("p3", 400, Some("invalid_request"), true),
        ("p4", 200, None, true),
        ("p5", 400, Some("invalid_grant"), false),
    ] {
        // A project each, so none is answered from the cache.
        let target = Target::Gcp {
            project_id: project.into(),
            project_name: "A".into(),
        };
        let profile = omnifob_core::Profile::new("g", project, "user", target);
        let source = Source::new(config.clone(), profile);
        let mut provision = omnifob_core::provision::gcp_adc_endpoint(source.into())
            .await
            .unwrap();
        let adc = std::fs::read_to_string(&provision.set[0].1).unwrap();
        let adc: serde_json::Value = serde_json::from_str(&adc).unwrap();
        let request = reqwest::Client::new()
            .post(adc["token_url"].as_str().unwrap())
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", adc["refresh_token"].as_str().unwrap()),
            ])
            .send();
        let answer = tokio::select! {
            () = provision.tasks.remove(0) => unreachable!(),
            answer = request => answer.unwrap(),
        };
        let got = answer.status();
        let body: serde_json::Value = answer.json().await.unwrap();
        assert_eq!(got, status, "{body}");
        assert_eq!(body["error"].as_str(), error, "{body}");
        assert_eq!(gcp::account("g").unwrap().is_some(), signed_in, "{body}");
    }
}

/// Under an agent's cap, the ADC endpoint asks for service account tokens
/// of the capped lifetime, which are not cached, and hands the same one to
/// the requests that follow while it lasts.
#[tokio::test]
async fn the_adc_endpoint_caps_service_accounts_and_reuses_their_tokens() {
    let (_guard, server) = setup().await;
    let gcp_config = gcp_config("");
    browser_login(&server, "g", &gcp_config).await;
    let mut config = Config::default();
    config
        .integrations
        .insert("g".into(), Integration::Gcp(gcp_config));
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken",
        ))
        .and(body_partial_json(json!({ "lifetime": "900s" })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(100))
                .set_body_json(json!({
                    "accessToken": "sa-capped",
                    "expireTime": "2100-01-01T00:00:00Z",
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let profile = omnifob_core::Profile::new(
        "g",
        "proj-b",
        "deploy",
        Target::GcpServiceAccount {
            label: "deploy".into(),
            project_id: Some("proj-b".into()),
        },
    );
    let source = std::sync::Arc::new(
        Source::new(config, profile).ttl(Some(jiff::SignedDuration::from_mins(15))),
    );
    let mut provision = omnifob_core::provision::gcp_adc_endpoint(source.clone())
        .await
        .unwrap();
    let file = std::path::PathBuf::from(&provision.set[0].1);
    let adc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let token_url = adc["token_url"].as_str().unwrap().to_string();
    let secret = adc["refresh_token"].as_str().unwrap().to_string();
    let task = provision.tasks.remove(0);
    let http = reqwest::Client::new();
    let refresh = || {
        http.post(&token_url)
            .form(&[("grant_type", "refresh_token"), ("refresh_token", &secret)])
            .send()
    };
    let (first, second) = tokio::select! {
        () = task => unreachable!(),
        out = async {
            // At once, while the token is still being fetched.
            let (first, second) = tokio::join!(refresh(), refresh());
            let first: serde_json::Value = first.unwrap().json().await.unwrap();
            let second: serde_json::Value = second.unwrap().json().await.unwrap();
            (first, second)
        } => out,
    };
    assert_eq!(first["access_token"], "sa-capped");
    assert_eq!(second["access_token"], "sa-capped");
    // gcloud's file gets the same one.
    let provision = omnifob_core::provision::gcp_token_file(source)
        .await
        .unwrap();
    let file = std::fs::read_to_string(&provision.set[0].1).unwrap();
    assert_eq!(file, "sa-capped");
}

/// `check` renews the sign-in to prove it and names the account; a refused
/// refresh token ends the sign-in.
#[tokio::test]
async fn check_renews_the_sign_in_and_names_the_account() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    let renewed = Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .mount_as_scoped(&server)
        .await;
    assert_eq!(
        gcp::check("g", &config).await.unwrap(),
        "signed in as me@example.com"
    );
    drop(renewed);
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Token has been expired or revoked.",
        })))
        .mount(&server)
        .await;
    let err = gcp::check("g", &config).await.unwrap_err();
    assert!(matches!(err, Error::NeedsLogin { .. }), "{err}");
}

/// An access token IAM Credentials refuses with 401 before its time is
/// renewed, and impersonation tried once more with the new one.
#[tokio::test]
async fn impersonation_renews_a_refused_access_token_once() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    let generate =
        "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken";
    Mock::given(method("POST"))
        .and(path(generate))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(generate))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "sa-token",
            "expireTime": "2100-01-01T00:00:00Z",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-3",
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;
    let sa = gcp::service_account_credentials("g", &config, "deploy", None)
        .await
        .unwrap();
    assert_eq!(sa.env["CLOUDSDK_AUTH_ACCESS_TOKEN"], "sa-token");
    let requests = server.received_requests().await.unwrap();
    let bearers: Vec<String> = requests
        .iter()
        .filter(|r| r.url.path() == generate)
        .map(|r| r.headers["authorization"].to_str().unwrap().to_string())
        .collect();
    assert_eq!(bearers.len(), 2, "{bearers:?}");
    assert_eq!(bearers[1], "Bearer user-access-3", "{bearers:?}");
    assert_ne!(bearers[0], bearers[1]);
}

/// gcloud's token file holds the profile's token, privately, in place of
/// the variable gcloud would read first, and goes when the command ends.
#[tokio::test]
async fn the_token_file_holds_the_token_for_gcloud() {
    let (_guard, _server) = setup().await;
    let config = Config::parse("[integrations.g]\ntype = \"gcp\"\n").unwrap();
    let profile = omnifob_core::Profile::new(
        "g",
        "proj-a",
        "user",
        Target::Gcp {
            project_id: "proj-a".into(),
            project_name: "proj-a".into(),
        },
    );
    let creds = omnifob_core::Credentials {
        env: [("CLOUDSDK_AUTH_ACCESS_TOKEN".into(), "user-access-1".into())].into(),
        expires_at: Some("2100-01-01T00:00:00Z".parse().unwrap()),
        ..Default::default()
    };
    let source = Source::new(config, profile).starting_with(creds);
    let provision = omnifob_core::provision::gcp_token_file(source.into())
        .await
        .unwrap();
    let file = provision
        .set
        .iter()
        .find(|(k, _)| k == "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE")
        .map(|(_, v)| std::path::PathBuf::from(v))
        .unwrap();
    assert_eq!(provision.remove, ["CLOUDSDK_AUTH_ACCESS_TOKEN"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "user-access-1");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(provision);
    assert!(!file.exists());
    // Only a Google profile's credentials have a token to write.
    let config = Config::parse("[integrations.g]\ntype = \"gcp\"\n").unwrap();
    let profile = omnifob_core::Profile::new(
        "g",
        "proj-a",
        "user",
        Target::Gcp {
            project_id: "proj-a".into(),
            project_name: "proj-a".into(),
        },
    );
    let source = Source::new(config, profile).starting_with(omnifob_core::Credentials::default());
    let err = omnifob_core::provision::gcp_token_file(source.into())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("not a Google Cloud profile"), "{err}");
}

#[tokio::test]
async fn quota_project_exports_vars_and_sends_user_project_header() {
    let (_guard, server) = setup().await;
    let config = gcp_config("quota_project = \"billing-1\"");
    browser_login(&server, "qp", &config).await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(wiremock::matchers::header(
            "x-goog-user-project",
            "billing-1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-a", "name": "Proj A" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let profiles = gcp::discover("qp", &config).await.unwrap();
    assert!(profiles.iter().any(|p| p.id == "qp/proj-a/user"));

    let creds = gcp::user_credentials("qp", &config, "proj-a")
        .await
        .unwrap();
    assert_eq!(creds.env["GOOGLE_CLOUD_QUOTA_PROJECT"], "billing-1");
    assert_eq!(creds.env["CLOUDSDK_BILLING_QUOTA_PROJECT"], "billing-1");

    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken",
        ))
        .and(wiremock::matchers::header(
            "x-goog-user-project",
            "billing-1",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "sa-tok",
            "expireTime": "2100-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let sa_creds = gcp::service_account_credentials("qp", &config, "deploy", None)
        .await
        .unwrap();
    assert_eq!(sa_creds.env["GOOGLE_CLOUD_QUOTA_PROJECT"], "billing-1");
}

#[tokio::test]
async fn a_malformed_token_answer_does_not_show_the_token() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "g", &config).await;
    let endpoint =
        "/v1/projects/-/serviceAccounts/deploy@proj-b.iam.gserviceaccount.com:generateAccessToken";
    for (status, body, says) in [
        (
            200,
            json!({ "accessToken": ["sentinel-7f3a"], "expireTime": "2100-01-01T00:00:00Z" }),
            "unexpected answer",
        ),
        (
            200,
            json!({ "accessToken": "a", "expireTime": "sentinel-7f3a" }),
            "unexpected answer",
        ),
        (
            400,
            json!({ "accessToken": "sentinel-7f3a" }),
            "JSON of an unexpected shape",
        ),
    ] {
        let answer = Mock::given(method("POST"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount_as_scoped(&server)
            .await;
        let err = gcp::service_account_credentials("g", &config, "deploy", None)
            .await
            .unwrap_err();
        let msg = format!("{:#}", anyhow::Error::from(err));
        assert!(!msg.contains("sentinel"), "the token is in the error");
        assert!(msg.contains(says), "{says}");
        drop(answer);
    }
}

#[tokio::test]
async fn a_renewal_needs_the_sign_in_to_itself() {
    let (guard, server) = setup().await;
    let config = gcp_config("");
    browser_login(&server, "held", &config).await;
    let call = gcp::user_credentials("held", &config, "proj-a");
    guard.refused_while_held("held", &server, call).await;
}

/// A code works once, so a lost answer is not asked for again; a refresh
/// token can be used again, so a renewal recovers.
#[tokio::test]
async fn a_code_is_exchanged_once_and_a_renewal_is_repeated() {
    let (_guard, server) = setup().await;
    let config = gcp_config("");
    let busy = async |grant: &str| {
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains(format!("grant_type={grant}")))
            .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
            .up_to_n_times(1)
            .expect(1)
            .with_priority(1)
            .mount(&server)
            .await;
    };
    busy("authorization_code").await;
    mock_code_exchange(&server).await;
    let login = || gcp::login("g", &config, false, |_| {}, || Ok("code".to_string()));
    let err = login().await.unwrap_err();
    assert!(format!("{err:#}").contains("503"), "{err:#}");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    login().await.unwrap();
    busy("refresh_token").await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-2",
            "expires_in": 3599,
            "id_token": id_token_until(4_000_000_000),
        })))
        .expect(1)
        .mount(&server)
        .await;
    gcp::id_token("g", &config).await.unwrap();
    server.verify().await;
}
