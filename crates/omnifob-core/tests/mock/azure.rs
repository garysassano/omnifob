//! Entra ID sign-in and Resource Manager discovery against a mock. Secrets go
//! to an in-memory store, never the keychain.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::support::Scratch;
use base64::Engine;
use omnifob_core::config::{AzureConfig, Config, Integration};
use omnifob_core::providers::azure;
use omnifob_core::{Endpoints, Error, Target};
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOME: &str = "11111111-1111-1111-1111-111111111111";
const GUEST: &str = "22222222-2222-2222-2222-222222222222";
const LOCKED: &str = "33333333-3333-3333-3333-333333333333";

async fn setup() -> (Scratch, MockServer) {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        azure: Some(server.uri()),
        ..Default::default()
    };
    (Scratch::new("omnifob-azure-test", endpoints), server)
}

fn azure_config(extra: &str) -> AzureConfig {
    let text = format!(
        r#"
        [integrations.work]
        type = "azure"
        {extra}
        "#
    );
    match Config::parse(&text)
        .unwrap()
        .integrations
        .remove("work")
        .unwrap()
    {
        Integration::Azure(c) => c,
        _ => unreachable!(),
    }
}

fn id_token() -> String {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(json!({ "preferred_username": "me@contoso.com", "tid": HOME }).to_string());
    format!("h.{payload}.s")
}

pub fn tokens(access: &str, refresh: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "token_type": "Bearer",
        "access_token": access,
        "expires_in": 3599,
        "refresh_token": refresh,
        "id_token": id_token(),
    }))
}

fn url_pairs(query: &str) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{query}"))
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Signs in with the device flow: pending once, then approved.
async fn device_login(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/devicecode"))
        .and(body_string_contains(
            "client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46",
        ))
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
        .and(path("/organizations/oauth2/v2.0/token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "authorization_pending",
        })))
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(tokens("home-1", "refresh-1"))
        .mount(server)
        .await;
    let mut shown = None;
    let user = azure::login("work", &azure_config(""), false, |p| {
        shown = Some((p.url.to_string(), p.user_code.map(str::to_string)));
    })
    .await
    .unwrap();
    assert_eq!(user, "me@contoso.com");
    assert_eq!(
        shown,
        Some((
            "https://microsoft.com/devicelogin".to_string(),
            Some("ABCD-EFGH".to_string())
        ))
    );
}

#[tokio::test]
async fn browser_sign_in_follows_az() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/contoso.onmicrosoft.com/oauth2/v2.0/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=code-1"))
        .respond_with(tokens("home-1", "refresh-1"))
        .expect(1)
        .mount(&server)
        .await;
    let config = azure_config(r#"tenant = "contoso.onmicrosoft.com""#);
    let opened = std::sync::Arc::new(std::sync::Mutex::new(None));
    let seen = opened.clone();
    let browser = std::sync::Arc::new(std::sync::Mutex::new(None));
    let started = browser.clone();
    azure::login("work", &config, true, move |p| {
        let url = reqwest::Url::parse(p.url).unwrap();
        assert_eq!(url.path(), "/contoso.onmicrosoft.com/oauth2/v2.0/authorize");
        let query = url_pairs(url.query().unwrap());
        let redirect = reqwest::Url::parse(&query["redirect_uri"]).unwrap();
        let state = query["state"].clone();
        *seen.lock().unwrap() = Some(query);
        *started.lock().unwrap() = Some(std::thread::spawn(move || {
            let mut s =
                std::net::TcpStream::connect(("127.0.0.1", redirect.port().unwrap())).unwrap();
            write!(
                s,
                "GET /?code=code-1&state={state}&session_state=x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            .unwrap();
            let mut reply = String::new();
            s.read_to_string(&mut reply).unwrap();
            reply
        }));
    })
    .await
    .unwrap();
    let reply = browser.lock().unwrap().take().unwrap().join().unwrap();
    assert!(reply.contains("Sign-in approved"), "{reply}");
    let query = opened.lock().unwrap().take().unwrap();
    assert_eq!(query["client_id"], "04b07795-8ddb-461a-bbee-02f9e1bf7b46");
    assert!(query["redirect_uri"].starts_with("http://localhost:"));
    assert_eq!(
        query["scope"],
        "https://management.core.windows.net//.default offline_access openid profile"
    );
    assert_eq!(query["prompt"], "select_account");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        azure::account("work").unwrap().as_deref(),
        Some("me@contoso.com")
    );
    let integration = omnifob_core::Integration::Azure(config.clone());
    let snapshot = omnifob_core::providers::snapshot("work", &integration).unwrap();
    assert_eq!(snapshot.sign_in, omnifob_core::providers::SignIn::Token);
    assert_eq!(snapshot.account.as_deref(), Some("me@contoso.com"));
    // `fob login` keeps the sign-in only for the tenant it was made for.
    assert!(azure::session_matches("work", &config).unwrap());
    let home = azure_config(&format!(r#"tenant = "{HOME}""#));
    assert!(azure::session_matches("work", &home).unwrap());
    let other = azure_config(r#"tenant = "fabrikam.onmicrosoft.com""#);
    assert!(!azure::session_matches("work", &other).unwrap());
    assert!(!azure::session_matches("work", &azure_config("")).unwrap());
}

#[tokio::test]
async fn discovery_walks_tenants_and_skips_refusing_ones() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    // Refresh tokens rotate: each tenant's renewal returns a new one.
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-1"))
        .respond_with(tokens("home-2", "refresh-2"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/{GUEST}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-2"))
        .respond_with(tokens("guest-1", "refresh-3"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/{LOCKED}/oauth2/v2.0/token")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "interaction_required",
            "error_description": "AADSTS50076: MFA needed.\r\nTrace ID: x",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .and(header("authorization", "Bearer home-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": HOME }, { "tenantId": GUEST }, { "tenantId": LOCKED }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .and(query_param("api-version", "2022-12-01"))
        .and(header("authorization", "Bearer home-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                { "subscriptionId": "sub-a", "displayName": "Prod", "state": "Enabled" },
                { "subscriptionId": "sub-off", "displayName": "Old", "state": "Disabled" },
            ],
            "nextLink": format!("{}/subscriptions?api-version=2022-12-01&$skiptoken=2", server.uri()),
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .and(query_param("$skiptoken", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "subscriptionId": "sub-b", "displayName": "Dev Box" }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .and(header("authorization", "Bearer guest-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            // Also reachable from the home tenant: kept once.
            "value": [{ "subscriptionId": "sub-a", "displayName": "Prod" },
                      { "subscriptionId": "sub-c", "displayName": "Partner" },
                      // Named like the home tenant's, so both get their IDs.
                      { "subscriptionId": "sub-d", "displayName": "Dev-Box" },
                      // Deleted, and the home tenant's again in capitals.
                      { "subscriptionId": "sub-e", "displayName": "Gone", "state": "Deleted" },
                      { "subscriptionId": "SUB-A", "displayName": "Prod Again" }],
        })))
        .mount(&server)
        .await;

    let profiles = azure::discover("work", &azure_config(""), &[])
        .await
        .unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "work/prod/user",
            "work/dev-box-sub-b/user",
            "work/partner/user",
            "work/dev-box-sub-d/user"
        ]
    );
    assert_eq!(
        profiles[2].target,
        Target::Azure {
            subscription_id: "sub-c".into(),
            subscription_name: "Partner".into(),
            tenant_id: GUEST.into(),
        }
    );

    // A config now naming another tenant needs a new sign-in.
    let err = azure::discover("work", &azure_config("tenant = \"contoso.example\""), &[])
        .await
        .unwrap_err();
    assert!(
        matches!(err, omnifob_core::Error::NeedsLogin { .. }),
        "{err:?}"
    );
}

/// Subscription lists overlap, merge in tenant order, and a guest tenant
/// whose list fails for now keeps what was known of it rather than failing
/// the whole discovery. One that refuses the listing is skipped.
#[tokio::test]
async fn discovery_lists_tenants_together_and_keeps_those_that_fail_for_now() {
    const FAILING: &str = "44444444-4444-4444-4444-444444444444";
    const MALFORMED: &str = "55555555-5555-5555-5555-555555555555";
    const EMPTY: &str = "66666666-6666-6666-6666-666666666666";
    let (_guard, server) = setup().await;
    device_login(&server).await;
    for (tenant, used, access, rotated) in [
        (HOME, "refresh-1", "home-2", "refresh-2"),
        (GUEST, "refresh-2", "guest-1", "refresh-3"),
        (FAILING, "refresh-3", "failing-1", "refresh-4"),
        (MALFORMED, "refresh-4", "malformed-1", "refresh-5"),
        (EMPTY, "refresh-5", "empty-1", "refresh-6"),
    ] {
        Mock::given(method("POST"))
            .and(path(format!("/{tenant}/oauth2/v2.0/token")))
            .and(body_string_contains(format!("refresh_token={used}")))
            .respond_with(tokens(access, rotated))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": HOME }, { "tenantId": GUEST }, { "tenantId": FAILING }, { "tenantId": MALFORMED }, { "tenantId": EMPTY }],
        })))
        .mount(&server)
        .await;
    let delay = std::time::Duration::from_millis(1000);
    for (token, subs) in [
        ("empty-1", json!([])),
        (
            "home-2",
            json!([{ "subscriptionId": "sub-a", "displayName": "Prod" }]),
        ),
        (
            "guest-1",
            json!([{ "subscriptionId": "sub-a", "displayName": "Prod" },
                   { "subscriptionId": "sub-c", "displayName": "Partner" }]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .and(header("authorization", format!("Bearer {token}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "value": subs }))
                    .set_delay(delay),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .and(header("authorization", "Bearer failing-1"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    // A successful HTTP status with a missing list is not an empty list.
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .and(header("authorization", "Bearer malformed-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let known = [
        ("Partner Three", MALFORMED),
        ("Cleared", EMPTY),
        ("Partner Two", FAILING),
        ("Left Behind", GUEST),
    ]
    .map(|(name, tenant_id)| {
        let target = Target::Azure {
            subscription_id: format!("sub-{name}"),
            subscription_name: name.into(),
            tenant_id: tenant_id.into(),
        };
        omnifob_core::Profile::new("work", name, "user", target)
    });
    let started = std::time::Instant::now();
    let profiles = azure::discover("work", &azure_config(""), &known)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    let found: Vec<_> = profiles
        .iter()
        .map(|p| match &p.target {
            Target::Azure { tenant_id, .. } => (p.id.as_str(), tenant_id.as_str()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            ("work/prod/user", HOME),
            ("work/partner/user", GUEST),
            ("work/partner-two/user", FAILING),
            ("work/partner-three/user", MALFORMED)
        ]
    );
    assert!(
        elapsed < delay * 2,
        "the lists did not overlap: {elapsed:?}"
    );
}

/// A `nextLink` back to a page already read fails the listing, and is not
/// shown.
#[tokio::test]
async fn a_next_link_that_leads_back_is_not_followed() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .respond_with(tokens("home-2", "refresh-2"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": HOME }],
            "nextLink": format!("{}/tenants?$skiptoken=secret", server.uri()),
        })))
        .expect(2)
        .mount(&server)
        .await;
    let error = azure::discover("work", &azure_config(""), &[])
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("did not finish"), "{error}");
    assert!(!error.contains("secret"), "{error}");
}

#[tokio::test]
async fn a_next_link_to_another_host_is_not_followed() {
    let (_guard, server) = setup().await;
    let elsewhere = MockServer::start().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .respond_with(tokens("home-2", "refresh-2"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": HOME }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "subscriptionId": "sub-a", "displayName": "Prod" }],
            "nextLink": format!("{}/subscriptions?$skiptoken=2", elsewhere.uri()),
        })))
        .mount(&server)
        .await;

    let err = azure::discover("work", &azure_config(""), &[])
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("nextLink"), "{err}");
    assert!(
        elsewhere.received_requests().await.unwrap().is_empty(),
        "the token went to another host"
    );
}

#[tokio::test]
async fn credentials_name_the_subscription_and_tenant() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{GUEST}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-1"))
        .respond_with(tokens("guest-1", "refresh-2"))
        .expect(1)
        .mount(&server)
        .await;
    let config = azure_config("");
    let creds = azure::credentials("work", &config, "sub-c", GUEST)
        .await
        .unwrap();
    assert_eq!(creds.env["AZURE_ACCESS_TOKEN"], "guest-1");
    assert_eq!(creds.env["AZURE_SUBSCRIPTION_ID"], "sub-c");
    assert_eq!(creds.env["ARM_SUBSCRIPTION_ID"], "sub-c");
    assert_eq!(creds.env["AZURE_TENANT_ID"], GUEST);
    assert_eq!(creds.env["ARM_TENANT_ID"], GUEST);

    // The rotated refresh token is the one used next.
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-2"))
        .respond_with(tokens("home-2", "refresh-3"))
        .expect(1)
        .mount(&server)
        .await;
    azure::credentials("work", &config, "sub-a", HOME)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_ended_sign_in_asks_for_a_new_one() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "AADSTS700082: The refresh token has expired.",
        })))
        .mount(&server)
        .await;
    match azure::credentials("work", &azure_config(""), "sub-a", HOME).await {
        Err(Error::NeedsLogin { reason, .. }) => {
            assert!(reason.contains("AADSTS700082"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !azure::is_signed_in("work").unwrap(),
        "the dead sign-in is forgotten"
    );
}

/// Runs `future` while `task` serves, as `fob exec` does with its command.
async fn while_serving<T>(
    task: omnifob_core::provision::Task,
    future: impl std::future::Future<Output = T>,
) -> T {
    tokio::select! {
        () = task => unreachable!("the endpoint never ends"),
        out = future => out,
    }
}

#[tokio::test]
async fn the_managed_identity_endpoint_mints_for_any_resource_with_its_secret() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains(
            "scope=https%3A%2F%2Fvault.azure.net%2F.default+offline_access",
        ))
        .respond_with(tokens("vault-1", "refresh-2"))
        // Kept per resource while it lasts: one exchange for two requests,
        // also when they arrive together.
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("storage.azure.com"))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .mount(&server)
        .await;
    let mut provision =
        omnifob_core::provision::azure_identity_endpoint("work".to_string(), HOME.to_string())
            .await
            .unwrap();
    let vars: HashMap<_, _> = provision.set.iter().cloned().collect();
    let endpoint = vars["IDENTITY_ENDPOINT"].clone();
    let secret = vars["IDENTITY_HEADER"].clone();
    assert!(endpoint.starts_with("http://127.0.0.1:"), "{endpoint}");
    assert!(provision.remove.contains(&"AZURE_CLIENT_ID".to_string()));
    let task = provision.tasks.remove(0);
    let http = reqwest::Client::new();
    let get = |header: Option<&str>, query: &[(&str, &str)]| {
        let mut request = http.get(&endpoint).query(query);
        if let Some(h) = header {
            request = request.header("X-IDENTITY-HEADER", h);
        }
        request.send()
    };
    let resource = [
        ("resource", "https://vault.azure.net"),
        ("api-version", "2019-08-01"),
    ];
    let (wrong, missing, user_assigned, empty, busy, first, second) = while_serving(task, async {
        let wrong = get(Some("guess"), &resource).await.unwrap().status();
        let missing = get(None, &resource).await.unwrap().status();
        let user_assigned = get(
            Some(&secret),
            &[("resource", "https://vault.azure.net"), ("client_id", "x")],
        )
        .await
        .unwrap()
        .status();
        let empty = get(Some(&secret), &[("resource", "")])
            .await
            .unwrap()
            .status();
        let busy = get(Some(&secret), &[("resource", "https://storage.azure.com")])
            .await
            .unwrap()
            .status();
        let json = || async {
            get(Some(&secret), &resource)
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        };
        let (first, second) = tokio::join!(json(), json());
        (wrong, missing, user_assigned, empty, busy, first, second)
    })
    .await;
    assert_eq!(empty, 400);
    // Entra ID's 5xx stays retryable for the SDKs.
    assert_eq!(busy, 503);
    assert_eq!(wrong, 401);
    assert_eq!(missing, 401);
    assert_eq!(user_assigned, 400);
    assert_eq!(first["access_token"], "vault-1");
    assert_eq!(first["resource"], "https://vault.azure.net");
    assert_eq!(first["token_type"], "Bearer");
    let expires_on: i64 = first["expires_on"].as_str().unwrap().parse().unwrap();
    assert!(expires_on > jiff::Timestamp::now().as_second() + 3000);
    assert_eq!(second["access_token"], "vault-1");
}

#[tokio::test]
async fn an_agent_session_reaches_entra_id_only_when_opted_in() {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        azure: Some(server.uri()),
        ..Default::default()
    };
    let _guard = Scratch::with(
        "omnifob-azure-agent",
        omnifob_core::Context::builder()
            .endpoints(endpoints)
            .agent(Some(omnifob_core::Agent {
                mark: false,
                session_id: Some("session-7".to_string()),
            })),
    );
    device_login(&server).await;
    // Default (`mark: false`): `client_session` is omitted.
    let unmarked = Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(|req: &wiremock::Request| {
            !req.url.query_pairs().any(|(k, _)| k == "client_session")
                && !String::from_utf8_lossy(&req.body).contains("client_session")
        })
        .respond_with(tokens("aks-0", "refresh-1"))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let (token, _) = azure::resource_token("work", HOME, omnifob_core::provision::AKS_SERVER_APP)
        .await
        .unwrap();
    assert_eq!(token, "aks-0");
    drop(unmarked);

    // Opt-in (`mark: true`): `client_session` reaches Entra ID.
    omnifob_core::Context::current().set_agent_mark(true);
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(query_param("client_session", "session-7"))
        .and(body_string_contains("client_session=session-7"))
        .and(body_string_contains(
            "scope=6dae42f8-4368-4678-94ff-3960e28e3630%2F.default+offline_access",
        ))
        .respond_with(tokens("aks-1", "refresh-2"))
        .expect(1)
        .mount(&server)
        .await;
    let (token, _) = azure::resource_token("work", HOME, omnifob_core::provision::AKS_SERVER_APP)
        .await
        .unwrap();
    assert_eq!(token, "aks-1");
    assert!(azure::resource_token("work", HOME, "a b").await.is_err());
}

/// A device code whose polls are answered with `answers`, in turn.
async fn device_code_answered(
    server: &MockServer,
    expires_in: u64,
    answers: Vec<ResponseTemplate>,
) {
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/devicecode"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dev-1",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://microsoft.com/devicelogin",
            "expires_in": expires_in,
            "interval": 0,
        })))
        .mount(server)
        .await;
    let answers = std::sync::Mutex::new(answers.into_iter());
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(move |_: &wiremock::Request| {
            answers
                .lock()
                .unwrap()
                .next()
                .unwrap_or_else(|| ResponseTemplate::new(500))
        })
        .mount(server)
        .await;
}

fn refused(error: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({
        "error": error,
        "error_description": format!("AADSTS: {error}"),
    }))
}

/// Polling waits through `authorization_pending`, stops
/// at any other refusal with Entra ID's reason, and gives up once the code
/// has expired.
#[tokio::test]
async fn device_code_polling_follows_entra_id() {
    let (_guard, server) = setup().await;
    device_code_answered(
        &server,
        600,
        vec![
            refused("authorization_pending"),
            tokens("home-1", "refresh-1"),
        ],
    )
    .await;
    let user = azure::login("work", &azure_config(""), false, |_| {})
        .await
        .unwrap();
    assert_eq!(user, "me@contoso.com");

    let (_guard, server) = setup().await;
    device_code_answered(&server, 600, vec![refused("authorization_declined")]).await;
    let err = azure::login("work", &azure_config(""), false, |_| {})
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Entra ID refused the sign-in") && err.contains("authorization_declined"),
        "{err}"
    );
    assert!(!azure::is_signed_in("work").unwrap());

    let (_guard, server) = setup().await;
    device_code_answered(&server, 0, vec![refused("authorization_pending")]).await;
    let err = azure::login("work", &azure_config(""), false, |_| {})
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not approved in time"), "{err}");
}

/// `/tenants` is followed through its `nextLink` pages, as subscriptions
/// are.
#[tokio::test]
async fn discovery_follows_the_tenant_list_across_pages() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .respond_with(tokens("home-2", "refresh-2"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/{GUEST}/oauth2/v2.0/token")))
        .respond_with(tokens("guest-1", "refresh-3"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .and(query_param("$skiptoken", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": GUEST }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": HOME }],
            "nextLink": format!("{}/tenants?api-version=2022-12-01&$skiptoken=2", server.uri()),
        })))
        .mount(&server)
        .await;
    for (token, id, name) in [("home-2", "sub-a", "Prod"), ("guest-1", "sub-c", "Partner")] {
        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{ "subscriptionId": id, "displayName": name }],
            })))
            .mount(&server)
            .await;
    }
    let profiles = azure::discover("work", &azure_config(""), &[])
        .await
        .unwrap();
    let ids: Vec<_> = profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["work/prod/user", "work/partner/user"]);
}

/// A profile's check reads its subscription with its token, and reports
/// a refusal.
#[tokio::test]
async fn a_profile_check_reads_its_subscription() {
    let (_guard, server) = setup().await;
    Mock::given(method("GET"))
        .and(path("/subscriptions/sub-a"))
        .and(header("authorization", "Bearer arm-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "subscriptionId": "sub-a", "displayName": "Prod", "state": "Enabled",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions/sub-b"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let creds = |sub: &str| omnifob_core::Credentials {
        env: [
            ("AZURE_ACCESS_TOKEN", "arm-1"),
            ("AZURE_SUBSCRIPTION_ID", sub),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        ..Default::default()
    };
    let cfg = azure_config("");
    let said = azure::check_subscription(&cfg, &creds("sub-a"))
        .await
        .unwrap();
    assert_eq!(said, "reads subscription Prod");
    let err = azure::check_subscription(&cfg, &creds("sub-b"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("403"), "{err}");
    let err = azure::check_subscription(&cfg, &omnifob_core::Credentials::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("no token"), "{err}");
}

#[tokio::test]
async fn exclude_tenants_and_sovereign_cloud_endpoints_work() {
    let (_guard, server) = setup().await;
    let gov = azure_config(&format!(
        "cloud = \"us-gov\"\nexclude_tenants = [\"{GUEST}\"]"
    ));
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/devicecode"))
        .and(body_string_contains("management.core.usgovcloudapi.net"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "device_code": "dc-gov",
            "user_code": "GOV123",
            "verification_uri": "https://microsoft.com/deviceloginus",
            "expires_in": 900,
            "interval": 1,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/token"))
        .and(body_string_contains("device_code=dc-gov"))
        .respond_with(tokens("gov-tok", "gov-ref"))
        .mount(&server)
        .await;
    azure::login("gov", &gov, false, |_| {}).await.unwrap();

    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("management.core.usgovcloudapi.net"))
        .respond_with(tokens("home-gov", "gov-ref-2"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{"tenantId": HOME}, {"tenantId": GUEST}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{"subscriptionId": "sub-gov", "displayName": "GovSub", "state": "Enabled"}]
        })))
        .mount(&server)
        .await;
    // GUEST is excluded so no token exchange happens for it.
    let profiles = azure::discover("gov", &gov, &[]).await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, "gov/govsub/user");

    let creds = azure::credentials("gov", &gov, "sub-gov", HOME)
        .await
        .unwrap();
    assert_eq!(creds.env["ARM_ENVIRONMENT"], "usgovernment");
    assert!(azure::console_url(gov.cloud, "sub-gov", HOME).starts_with("https://portal.azure.us/"));
    // Changing cloud invalidates session_matches.
    assert!(!azure::session_matches("gov", &azure_config("cloud = \"china\"")).unwrap());
}

#[tokio::test]
async fn transient_429_and_503_are_retried_with_retry_after() {
    let (_guard, server) = setup().await;
    Mock::given(method("GET"))
        .and(path("/subscriptions/sub-a"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "0")
                .set_body_string("slow down"),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions/sub-a"))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions/sub-a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "subscriptionId": "sub-a",
            "displayName": "Recovered",
            "state": "Enabled",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let creds = omnifob_core::Credentials {
        env: [
            ("AZURE_ACCESS_TOKEN".into(), "tok".into()),
            ("AZURE_SUBSCRIPTION_ID".into(), "sub-a".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    let said = azure::check_subscription(&azure_config(""), &creds)
        .await
        .unwrap();
    assert_eq!(said, "reads subscription Recovered");
}

/// The managed identity endpoint turns each form of `resource` into the
/// scope the Azure CLI would ask for, and refuses every way of naming a
/// user-assigned identity.
#[tokio::test]
async fn the_managed_identity_endpoint_takes_every_resource_form() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    for (scope, token) in [
        // A URI, with and without the trailing slash (kept, as az keeps it).
        ("scope=https%3A%2F%2Fvault.azure.net%2F.default", "vault"),
        (
            "scope=https%3A%2F%2Fmanagement.azure.com%2F%2F.default",
            "arm",
        ),
        // An app ID, as AKS's server app is named.
        (
            "scope=6dae42f8-4368-4678-94ff-3960e28e3630%2F.default",
            "aks",
        ),
    ] {
        Mock::given(method("POST"))
            .and(path(format!("/{HOME}/oauth2/v2.0/token")))
            .and(body_string_contains(scope))
            .respond_with(tokens(token, "refresh-2"))
            .mount(&server)
            .await;
    }
    let mut provision =
        omnifob_core::provision::azure_identity_endpoint("work".to_string(), HOME.to_string())
            .await
            .unwrap();
    let vars: HashMap<_, _> = provision.set.iter().cloned().collect();
    let (endpoint, secret) = (
        vars["IDENTITY_ENDPOINT"].clone(),
        vars["IDENTITY_HEADER"].clone(),
    );
    let task = provision.tasks.remove(0);
    let http = reqwest::Client::new();
    let get = |query: Vec<(&'static str, &'static str)>| {
        http.get(&endpoint)
            .query(&query)
            .header("X-IDENTITY-HEADER", &secret)
            .send()
    };
    let (tokens_got, refused) = while_serving(task, async {
        let mut got = Vec::new();
        for resource in [
            "https://vault.azure.net",
            "https://management.azure.com/",
            "6dae42f8-4368-4678-94ff-3960e28e3630",
        ] {
            let body: serde_json::Value = get(vec![("resource", resource)])
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            got.push(
                body["access_token"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            );
        }
        let mut refused = Vec::new();
        for id in [
            "client_id",
            "principal_id",
            "object_id",
            "mi_res_id",
            "msi_res_id",
        ] {
            let status = get(vec![("resource", "https://vault.azure.net"), (id, "x")])
                .await
                .unwrap()
                .status()
                .as_u16();
            refused.push(status);
        }
        (got, refused)
    })
    .await;
    assert_eq!(tokens_got, ["vault", "arm", "aks"]);
    assert_eq!(refused, [400; 5]);
}

#[tokio::test]
async fn a_malformed_token_answer_does_not_show_the_token() {
    let (_guard, server) = setup().await;
    device_login(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ["sentinel-7f3a"],
            "expires_in": 3599,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/{GUEST}/oauth2/v2.0/token")))
        .respond_with(ResponseTemplate::new(400).set_body_string("access_token=sentinel-7f3a"))
        .mount(&server)
        .await;
    for (tenant, says) in [
        (HOME, "unexpected token response"),
        (GUEST, "26 bytes that are not JSON"),
    ] {
        let err = azure::credentials("work", &azure_config(""), "sub-a", tenant)
            .await
            .unwrap_err();
        let msg = format!("{:#}", anyhow::Error::from(err));
        assert!(!msg.contains("sentinel"), "the token is in the error");
        assert!(msg.contains(says), "{says}");
    }
}

#[tokio::test]
async fn a_token_request_needs_the_sign_in_to_itself() {
    let (guard, server) = setup().await;
    device_login(&server).await;
    let config = azure_config("");
    let call = azure::credentials("work", &config, "sub-a", HOME);
    guard.refused_while_held("work", &server, call).await;
}

/// A gateway's error while waiting for the approval is not the end of it.
#[tokio::test]
async fn device_polling_goes_on_past_a_server_error() {
    let (_guard, server) = setup().await;
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .up_to_n_times(1)
        .expect(1)
        .with_priority(1)
        .mount(&server)
        .await;
    device_login(&server).await;
}

/// A deterministic barrier responder for wiremock: signals `arrived` when the
/// provider request reaches the mock, then waits for `release` before sending
/// `template`.
struct BarrierResponder {
    arrived: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    template: ResponseTemplate,
}

impl wiremock::Respond for BarrierResponder {
    fn respond(&self, _request: &wiremock::Request) -> ResponseTemplate {
        self.arrived.notify_one();
        let rx = self.release.lock().unwrap().take();
        if let Some(rx) = rx {
            rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("barrier should be released before timeout");
        }
        self.template.clone()
    }
}

/// A hit for an already-cached resource completes before an unrelated slow
/// Entra ID exchange is released; concurrent misses for the same resource
/// share one exchange, cancellation and failed renewals leave the endpoint
/// usable, invalid auth headers fail immediately, and refresh-token rotation
/// stays serialized.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_azure_resources_are_served_during_an_unrelated_refresh() {
    use std::sync::{Arc, Mutex, mpsc};
    use tokio::sync::Notify;

    let (_guard, server) = setup().await;
    device_login(&server).await;

    // Resource A: warmed once with refresh-1 -> refresh-2.
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-1"))
        .and(body_string_contains("vault.azure.net"))
        .respond_with(tokens("vault-1", "refresh-2"))
        .expect(1)
        .mount(&server)
        .await;

    // Resource B: paused at a barrier, expecting rotated refresh-2 -> refresh-3.
    let b_arrived = Arc::new(Notify::new());
    let (b_tx, b_rx) = mpsc::channel();
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-2"))
        .and(body_string_contains("storage.azure.com"))
        .respond_with(BarrierResponder {
            arrived: b_arrived.clone(),
            release: Mutex::new(Some(b_rx)),
            template: tokens("storage-1", "refresh-3"),
        })
        .expect(1)
        .mount(&server)
        .await;

    // Resource C: paused at a barrier to exercise waiter cancellation,
    // expecting rotated refresh-3 -> refresh-4.
    let c_arrived = Arc::new(Notify::new());
    let (c_tx, c_rx) = mpsc::channel();
    Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-3"))
        .and(body_string_contains("graph.microsoft.com"))
        .respond_with(BarrierResponder {
            arrived: c_arrived.clone(),
            release: Mutex::new(Some(c_rx)),
            template: tokens("graph-1", "refresh-4"),
        })
        .expect(1)
        .mount(&server)
        .await;

    // Resource D: fails with 503 first (scoped so internal HTTP retries still
    // see 503), then succeeds on the client's retry with refresh-4 -> refresh-5.
    let d_outage = Mock::given(method("POST"))
        .and(path(format!("/{HOME}/oauth2/v2.0/token")))
        .and(body_string_contains("refresh_token=refresh-4"))
        .and(body_string_contains("management.azure.com"))
        .respond_with(ResponseTemplate::new(503).set_body_string("temporarily busy"))
        .mount_as_scoped(&server)
        .await;

    let mut provision =
        omnifob_core::provision::azure_identity_endpoint("work".to_string(), HOME.to_string())
            .await
            .unwrap();
    let vars: HashMap<_, _> = provision.set.iter().cloned().collect();
    let endpoint = vars["IDENTITY_ENDPOINT"].clone();
    let secret = vars["IDENTITY_HEADER"].clone();
    let task = provision.tasks.remove(0);
    let http = reqwest::Client::new();

    while_serving(task, async {
        let fetch = |header: Option<&str>, resource: &str| {
            let mut req = http
                .get(&endpoint)
                .query(&[("resource", resource), ("api-version", "2019-08-01")]);
            if let Some(h) = header {
                req = req.header("X-IDENTITY-HEADER", h);
            }
            req.send()
        };

        // 1. Warm resource A.
        let a_warm: serde_json::Value = fetch(Some(&secret), "https://vault.azure.net")
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(a_warm["access_token"], "vault-1");

        // 2. Start a cold request for B and wait until its exchange reaches Entra ID.
        let b1 = tokio::spawn({
            let http = http.clone();
            let endpoint = endpoint.clone();
            let secret = secret.clone();
            async move {
                http.get(&endpoint)
                    .query(&[
                        ("resource", "https://storage.azure.com"),
                        ("api-version", "2019-08-01"),
                    ])
                    .header("X-IDENTITY-HEADER", secret)
                    .send()
                    .await
                    .unwrap()
                    .json::<serde_json::Value>()
                    .await
                    .unwrap()
            }
        });
        b_arrived.notified().await;

        // Start a second concurrent miss for B; it should wait on the renewal
        // guard and then read the published cache entry without a second exchange.
        let b2 = tokio::spawn({
            let http = http.clone();
            let endpoint = endpoint.clone();
            let secret = secret.clone();
            async move {
                http.get(&endpoint)
                    .query(&[
                        ("resource", "https://storage.azure.com"),
                        ("api-version", "2019-08-01"),
                    ])
                    .header("X-IDENTITY-HEADER", secret)
                    .send()
                    .await
                    .unwrap()
                    .json::<serde_json::Value>()
                    .await
                    .unwrap()
            }
        });

        // 3. While B is still blocked at the barrier, a hit for cached resource A
        //    and an invalid-header request both complete immediately.
        let a_hit: serde_json::Value = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fetch(Some(&secret), "https://vault.azure.net"),
        )
        .await
        .expect("cached resource A must not wait on B's exchange")
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(a_hit["access_token"], "vault-1");

        let bad_auth = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fetch(Some("wrong-secret"), "https://vault.azure.net"),
        )
        .await
        .expect("invalid auth header must not wait on B's exchange")
        .unwrap()
        .status();
        assert_eq!(bad_auth, 401);

        // 4. Release B's barrier: both B1 and B2 get the single exchanged token.
        b_tx.send(()).unwrap();
        let (b1, b2) = tokio::join!(b1, b2);
        assert_eq!(b1.unwrap()["access_token"], "storage-1");
        assert_eq!(b2.unwrap()["access_token"], "storage-1");

        // 5. Cancellation: start C, start a waiter for C and abort the waiter
        //    before releasing C; the endpoint stays healthy and rotates tokens.
        let c1 = tokio::spawn({
            let http = http.clone();
            let endpoint = endpoint.clone();
            let secret = secret.clone();
            async move {
                http.get(&endpoint)
                    .query(&[
                        ("resource", "https://graph.microsoft.com"),
                        ("api-version", "2019-08-01"),
                    ])
                    .header("X-IDENTITY-HEADER", secret)
                    .send()
                    .await
                    .unwrap()
                    .json::<serde_json::Value>()
                    .await
                    .unwrap()
            }
        });
        c_arrived.notified().await;
        let cancelled_waiter = tokio::spawn({
            let http = http.clone();
            let endpoint = endpoint.clone();
            let secret = secret.clone();
            async move {
                let _ = http
                    .get(&endpoint)
                    .query(&[
                        ("resource", "https://graph.microsoft.com"),
                        ("api-version", "2019-08-01"),
                    ])
                    .header("X-IDENTITY-HEADER", secret)
                    .send()
                    .await;
            }
        });
        // Give the waiter a moment to connect and queue on the renewal guard, then cancel it.
        tokio::task::yield_now().await;
        cancelled_waiter.abort();
        let _ = cancelled_waiter.await;
        c_tx.send(()).unwrap();
        assert_eq!(c1.await.unwrap()["access_token"], "graph-1");

        // 6. Failed renewal (503) caches nothing and releases the guard for retry.
        let d_fail = fetch(Some(&secret), "https://management.azure.com")
            .await
            .unwrap();
        assert_eq!(d_fail.status(), 503);
        drop(d_outage);
        Mock::given(method("POST"))
            .and(path(format!("/{HOME}/oauth2/v2.0/token")))
            .and(body_string_contains("refresh_token=refresh-4"))
            .and(body_string_contains("management.azure.com"))
            .respond_with(tokens("mgmt-1", "refresh-5"))
            .expect(1)
            .mount(&server)
            .await;
        let d_retry: serde_json::Value = fetch(Some(&secret), "https://management.azure.com")
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(d_retry["access_token"], "mgmt-1");

        // Cached resource A is still served cleanly after all refreshes.
        let a_after: serde_json::Value = fetch(Some(&secret), "https://vault.azure.net")
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(a_after["access_token"], "vault-1");
    })
    .await;
}
