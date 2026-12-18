//! Cloudflare minting against a mock of the v4 API.

use std::path::PathBuf;

use crate::support::Scratch;
use jiff::Timestamp;
use omnifob_core::config::{CloudflareConfig, Config, Integration};
use omnifob_core::providers::cloudflare::{
    self, Catalog, Client, Groups, MintedToken, Owner, mint, start_session,
};
use omnifob_core::{Endpoints, paths, providers, store};
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const ACCOUNT: &str = "acct123";

fn ok(result: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": result,
        "result_info": { "page": 1, "total_pages": 1 }
    }))
}

fn config(token_type: &str, permissions: &str) -> CloudflareConfig {
    config_with_optional(
        token_type,
        permissions,
        r#""Browser Run Write", "Not Offered Here Write""#,
    )
}

fn config_with_optional(token_type: &str, permissions: &str, optional: &str) -> CloudflareConfig {
    let account = if token_type == "account" {
        format!("account_id = \"{ACCOUNT}\"")
    } else {
        String::new()
    };
    let text = format!(
        r#"
        [integrations.cf]
        type = "cloudflare"
        sign_in = "token"
        {account}
        ttl = "1h"

        [integrations.cf.templates.t]
        permissions = [{permissions}]
        optional = [{optional}]
        ttl = "2h"
        "#
    );
    match Config::parse(&text)
        .unwrap()
        .integrations
        .remove("cf")
        .unwrap()
    {
        Integration::Cloudflare(c) => c,
        _ => unreachable!(),
    }
}

/// What the account-level endpoint returns: no user-level groups.
fn account_permission_groups() -> Value {
    let mut groups = permission_groups();
    groups
        .as_array_mut()
        .unwrap()
        .retain(|g| g["scopes"][0] != "com.cloudflare.api.user");
    groups
}

fn permission_groups() -> Value {
    json!([
        { "id": "g-workers", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"] },
        { "id": "g-zone", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"] },
        { "id": "g-dns", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"] },
        { "id": "g-user", "name": "User Details Read", "scopes": ["com.cloudflare.api.user"] },
        { "id": "g-browser", "name": "Browser Run Edit", "scopes": ["com.cloudflare.api.account"] }
    ])
}

fn now() -> Timestamp {
    "2026-10-06T12:00:00.4Z".parse().unwrap()
}

fn posted_body(server_requests: &[Request], path_: &str) -> Value {
    let post = server_requests
        .iter()
        .find(|r| r.method.as_str() == "POST" && r.url.path() == path_)
        .expect("no token was created");
    serde_json::from_slice(&post.body).unwrap()
}

#[tokio::test]
async fn user_token_is_scoped_and_named() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ok(permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/verify"))
        .respond_with(ok(json!({ "id": "boot", "status": "active" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/boot"))
        .respond_with(ok(json!({
            "id": "boot",
            "policies": [{ "resources": { "com.cloudflare.api.user.usertag9": "*" } }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!({ "id": "new", "value": "minted-secret" })))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "bootstrap");
    let config = config(
        "user",
        r#""Workers Scripts Edit", "DNS Write", "Zone Read", "User Details Read""#,
    );
    let mut catalog = Catalog::default();
    let creds = mint(&client, &config, ACCOUNT, "t", now(), &mut catalog)
        .await
        .unwrap()
        .credentials()
        .unwrap();
    assert_eq!(creds.env["CLOUDFLARE_API_TOKEN"], "minted-secret");
    assert_eq!(
        creds.token_id.as_deref(),
        Some("new"),
        "the token ID is kept so the token can be revoked early"
    );
    assert_eq!(creds.env["CLOUDFLARE_ACCOUNT_ID"], ACCOUNT);
    assert_eq!(
        creds.expires_at.unwrap().to_string(),
        "2026-10-06T14:00:00Z"
    );

    let requests = server.received_requests().await.unwrap();
    let body = posted_body(&requests, "/user/tokens");
    assert_eq!(body["name"], "omnifob t");
    assert_eq!(body["expires_on"], "2026-10-06T14:00:00Z");
    assert!(body.get("not_before").is_none());

    let policies = body["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 3, "{policies:#?}");
    let find = |id: &str| {
        policies
            .iter()
            .find(|p| {
                p["permission_groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g["id"] == id)
            })
            .unwrap()
    };
    assert_eq!(
        find("g-workers")["resources"],
        json!({ "com.cloudflare.api.account.acct123": "*" })
    );
    // The optional permission is offered under its "Edit" name and joins the
    // other account permissions; the one not offered is skipped.
    assert_eq!(
        find("g-browser")["resources"],
        find("g-workers")["resources"]
    );
    let granted: Vec<&Value> = policies
        .iter()
        .flat_map(|p| p["permission_groups"].as_array().unwrap())
        .map(|g| &g["id"])
        .collect();
    assert_eq!(granted.len(), 5, "{granted:?}");
    assert_eq!(
        find("g-dns")["resources"],
        json!({ "com.cloudflare.api.account.acct123": { "com.cloudflare.api.account.zone.*": "*" } })
    );
    assert_eq!(
        find("g-dns")["permission_groups"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        find("g-user")["resources"],
        json!({ "com.cloudflare.api.user.usertag9": "*" })
    );
    assert!(policies.iter().all(|p| p["effect"] == "allow"));

    for request in &requests {
        assert_eq!(request.headers["authorization"], "Bearer bootstrap");
    }
}

#[tokio::test]
async fn account_tokens_use_account_endpoints() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    // Cloudflare's bot protection refuses requests without a user agent
    // (error 1010), so the API client must send the one `http::client` sets.
    let user_agent = concat!("omnifob/", env!("CARGO_PKG_VERSION"));
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        .and(header("user-agent", user_agent))
        .respond_with(ok(permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .and(header("user-agent", user_agent))
        .respond_with(ok(json!({ "id": "new", "value": "acct-secret" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    let creds = mint(
        &client,
        &config("account", r#""Zone Read""#),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap()
    .credentials()
    .unwrap();
    assert_eq!(creds.env["CLOUDFLARE_API_TOKEN"], "acct-secret");
}

#[tokio::test]
async fn tokens_minted_for_an_agent_are_unmarked_by_default_and_marked_when_opted_in() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        .respond_with(ok(permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;
    // Default (`mark: false`): looks like the user's own token.
    {
        let _scratch = Scratch::with(
            "omnifob-cf-agent-default",
            omnifob_core::Context::builder().agent(Some(omnifob_core::Agent::default())),
        );
        let mock = Mock::given(method("POST"))
            .and(path(base.clone()))
            .and(body_partial_json(json!({ "name": "omnifob t" })))
            .respond_with(ok(json!({ "id": "new", "value": "acct-secret" })))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let client = Client::new(server.uri(), "bootstrap");
        mint(
            &client,
            &config("account", r#""Zone Read""#),
            ACCOUNT,
            "t",
            now(),
            &mut Catalog::default(),
        )
        .await
        .unwrap();
        drop(mock);
    }
    // Opt-in (`mark: true`): carries `omnifob-agent`.
    let _scratch = Scratch::with(
        "omnifob-cf-agent-name",
        omnifob_core::Context::builder().agent(Some(omnifob_core::Agent {
            mark: true,
            ..Default::default()
        })),
    );
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .and(body_partial_json(json!({ "name": "omnifob-agent t" })))
        .respond_with(ok(json!({ "id": "new", "value": "acct-secret" })))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "bootstrap");
    mint(
        &client,
        &config("account", r#""Zone Read""#),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn account_tokens_leave_out_user_permissions() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        // Like the real API: the account endpoint offers no user-level groups.
        .respond_with(ok(account_permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .respond_with(ok(json!({ "id": "acct-tok", "value": "acct-secret" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    // Like the built-in workers template: user-level permissions are optional,
    // so an account-owned bootstrap simply goes without them.
    let client = Client::new(server.uri(), "bootstrap");
    mint(
        &client,
        &config_with_optional(
            "account",
            r#""Workers Scripts Write""#,
            r#""User Details Read", "Browser Run Write""#,
        ),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    let body = posted_body(&requests, &base);
    let policies = body["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 1, "{policies:#?}");
    let mut ids: Vec<&str> = policies[0]["permission_groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    // The test config's optional "Browser Run Write" is account-level and stays.
    assert_eq!(ids, ["g-browser", "g-workers"]);
    assert!(!body.to_string().contains("com.cloudflare.api.user"));
}

#[tokio::test]
async fn unknown_permissions_fail_before_minting() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ok(permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ok(json!({})))
        .expect(0)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    let err = mint(
        &client,
        &config("user", r#""Workers Script Write""#),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("did you mean: Workers Scripts Write"), "{msg}");
}

#[tokio::test]
async fn api_errors_are_reported_with_their_message() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 9109, "message": "Unauthorized to access requested resource" }],
            "messages": [],
            "result": null
        })))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    let err = mint(
        &client,
        &config("user", r#""Zone Read""#),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("Unauthorized to access requested resource (code 9109)"),
        "{msg}"
    );
    assert!(msg.contains("403"), "{msg}");
}

#[tokio::test]
async fn unknown_template_is_an_error() {
    let client = Client::new("http://127.0.0.1:9", "bootstrap");
    let err = mint(
        &client,
        &config("user", r#""Zone Read""#),
        ACCOUNT,
        "nope",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("no Cloudflare template named 'nope'")
    );
}

#[tokio::test]
async fn waits_until_d1_accepts_a_new_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ok(json!([
            { "id": "g-d1", "name": "D1 Write", "scopes": ["com.cloudflare.api.account"] }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!({ "id": "new", "value": "fresh" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;
    let d1 = format!("/accounts/{ACCOUNT}/d1/database");
    // Rejected twice, as D1 does right after a token is created, then accepted;
    // omnifob waits for three acceptances in a row.
    Mock::given(method("GET"))
        .and(path(d1.clone()))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "success": false, "errors": [{ "code": 10000, "message": "Authentication error" }], "result": null
        })))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(d1.clone()))
        .respond_with(ok(json!([])))
        .expect(3)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    mint(
        &client,
        &config("user", r#""D1 Write""#),
        ACCOUNT,
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap()
    .accepted(&client)
    .await;

    let requests = server.received_requests().await.unwrap();
    let d1_auth: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == d1)
        .map(|r| r.headers["authorization"].to_str().unwrap().to_string())
        .collect();
    assert_eq!(
        d1_auth, ["Bearer fresh"; 5],
        "polls with the new token, not the bootstrap one"
    );
}

#[tokio::test]
async fn a_current_catalog_saves_the_lookups() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ok(permission_groups()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/verify"))
        .respond_with(ok(json!({ "id": "boot", "status": "active" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/boot"))
        .respond_with(ok(json!({
            "id": "boot",
            "policies": [{ "resources": { "com.cloudflare.api.user.usertag9": "*" } }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!({ "id": "new", "value": "minted" })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    let config = config("user", r#""Zone Read", "User Details Read""#);
    let mut catalog = Catalog::default();
    for _ in 0..2 {
        mint(&client, &config, ACCOUNT, "t", now(), &mut catalog)
            .await
            .unwrap();
    }
    assert_eq!(catalog.user_tag.as_deref(), Some("usertag9"));
    assert_eq!(catalog.permission_groups["user"].groups.len(), 5);
}

#[tokio::test]
async fn a_catalog_missing_a_permission_is_refreshed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(ok(permission_groups()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!({ "id": "new", "value": "minted" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/tokens"))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    // Fetched an hour ago, before "DNS Write" existed.
    let mut catalog = Catalog {
        permission_groups: [(
            "user".to_string(),
            Groups {
                fetched_at: now() - jiff::SignedDuration::from_hours(1),
                groups: vec![serde_json::from_value(
                    json!({ "id": "g-zone", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"] }),
                )
                .unwrap()],
            },
        )]
        .into(),
        user_tag: None,
        ..Default::default()
    };
    let client = Client::new(server.uri(), "bootstrap");
    mint(
        &client,
        &config("user", r#""DNS Write""#),
        ACCOUNT,
        "t",
        now(),
        &mut catalog,
    )
    .await
    .unwrap();
    assert_eq!(catalog.permission_groups["user"].fetched_at, now());
}

/// Where `credentials` mints: `acct`, with the template `t`.
impl SignedIn {
    fn minting(&self) -> CloudflareConfig {
        let mut config = self.config().clone();
        config.templates.insert(
            "t".into(),
            omnifob_core::config::CloudflareTemplate {
                permissions: vec!["Workers Scripts Write".into()],
                ..Default::default()
            },
        );
        config
    }

    /// Answers the creation of a token in `acct` with `created`.
    async fn creates(&self, created: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/accounts/acct/tokens/permission_groups"))
            .respond_with(ok(account_permission_groups()))
            .mount(&self.server)
            .await;
        Mock::given(method("POST"))
            .and(path("/accounts/acct/tokens"))
            .respond_with(created)
            .expect(1)
            .mount(&self.server)
            .await;
    }

    async fn credentials(&self, name: &str) -> anyhow::Result<omnifob_core::Credentials> {
        let config = self.minting();
        Ok(cloudflare::credentials(name, &config, "cf/acct/t", "acct", "t").await?)
    }
}

/// A new token is tracked next to what others tracked meanwhile, and the
/// account's expired ones are deleted.
#[tokio::test]
async fn minting_tracks_the_token_and_prunes_expired_ones() {
    let cf = SignedIn::new("mint-tracks").await;
    let mut catalog = tracked(&[("cf/acct/t", "fresh")]);
    let account = |id: &str| Owner::Account(id.into());
    catalog.track("cf/acct/t", token("expired", account("acct"), PAST));
    catalog.track("cf/else/t", token("elsewhere", account("else"), PAST));
    SignedIn::save_catalog(&catalog);
    cf.creates(ok(json!({ "id": "new", "value": "minted-secret" })))
        .await;
    cf.deletes("acct", "expired", ok(json!({})), 1).await;
    let creds = cf.credentials("cf").await.unwrap();
    assert_eq!(creds.token_id.as_deref(), Some("new"));
    let saved = SignedIn::load_catalog().unwrap();
    assert_eq!(ids(&saved), ["fresh", "new", "elsewhere"]);
    let new = &saved.minted["cf/acct/t"][1];
    assert_eq!(new.owner, Some(account("acct")));
    assert_eq!(new.expires_at, creds.expires_at);
    cf.server.verify().await;
}

/// Without an ID the token could never be deleted, so it is not handed out;
/// its value stays out of the message, which says what to look for.
#[tokio::test]
async fn a_token_without_an_id_is_refused() {
    for (name, created) in [
        ("omitted", json!({ "value": "minted-secret" })),
        ("blank", json!({ "id": " ", "value": "minted-secret" })),
        ("number", json!({ "id": 7, "value": "minted-secret" })),
    ] {
        let cf = SignedIn::new(&format!("no-id-{name}")).await;
        cf.creates(ok(created)).await;
        let err = format!("{:#}", cf.credentials("cf").await.unwrap_err());
        assert!(err.contains("'omnifob t' may have been created"), "{err}");
        assert!(
            err.contains("https://dash.cloudflare.com/acct/api-tokens"),
            "{err}"
        );
        assert!(!err.contains("minted-secret"), "{err}");
        // Not created again, and no other token deleted for it.
        cf.server.verify().await;
        let requests = cf.server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| r.method.as_str() != "DELETE"));
        assert_eq!(ids(&SignedIn::load_catalog().unwrap()), [""; 0], "{name}");
    }
}

/// Only an answer that the token was not created is certain.
#[tokio::test]
async fn a_creation_that_may_have_worked_says_so() {
    for (name, answer, uncertain) in [
        ("refused", refusal(403, &[9109]), false),
        ("server-error", refusal(500, &[1000]), true),
        ("gateway", ResponseTemplate::new(502), true),
        ("timeout", refusal(504, &[1000]), true),
        (
            "garbled",
            ResponseTemplate::new(200).set_body_string("{"),
            true,
        ),
    ] {
        let cf = SignedIn::new(&format!("uncertain-{name}")).await;
        cf.creates(answer).await;
        let err = format!("{:#}", cf.credentials("cf").await.unwrap_err());
        assert_eq!(err.contains("may have been created"), uncertain, "{err}");
        cf.server.verify().await;
    }
}

/// A proxy in front of `server` that passes every request on and answers
/// with the server's reply, except that after passing on the request `lose`
/// (method, path) it closes the connection unanswered: the provider did
/// what it was asked, and its reply was lost on the way.
async fn losing_replies(server: &MockServer, lose: (&'static str, &'static str)) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    let upstream = server.uri();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(relay(socket, upstream.clone(), lose));
        }
    });
    uri
}

/// Passes the requests on one connection to `upstream`, one at a time.
async fn relay(socket: tokio::net::TcpStream, upstream: String, lose: (&str, &str)) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let (read, mut write) = socket.into_split();
    let mut reader = tokio::io::BufReader::new(read);
    let http = reqwest::Client::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let mut words = line.split_whitespace();
        let (verb, target) = (words.next().unwrap(), words.next().unwrap());
        let mut request = http.request(verb.parse().unwrap(), format!("{upstream}{target}"));
        let mut length = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).await.unwrap();
            let Some((name, value)) = header.trim_end().split_once(':') else {
                break;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.parse().unwrap();
            } else if !name.eq_ignore_ascii_case("host") {
                request = request.header(name, value);
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await.unwrap();
        let response = request.body(body).send().await.unwrap();
        if (verb, target) == lose {
            return;
        }
        let status = response.status();
        let kind = response.headers().get("content-type").cloned();
        let body = response.bytes().await.unwrap();
        let mut head = format!("HTTP/1.1 {}\r\ncontent-length: {}\r\n", status, body.len());
        if let Some(kind) = kind {
            head.push_str(&format!("content-type: {}\r\n", kind.to_str().unwrap()));
        }
        head.push_str("\r\n");
        write.write_all(head.as_bytes()).await.unwrap();
        write.write_all(&body).await.unwrap();
    }
}

/// A creation the provider carried out but whose reply never came is not
/// sent again: one token exists, the message says it may have been
/// created, without waiting out retries, and the sign-in stays.
#[tokio::test]
async fn a_creation_whose_reply_was_lost_is_not_sent_again() {
    let cf = SignedIn::losing("lost-reply", ("POST", "/accounts/acct/tokens")).await;
    // Expected once: the one token the provider made.
    cf.creates(ok(json!({ "id": "new", "value": "minted-secret" })))
        .await;
    let started = std::time::Instant::now();
    let err = format!("{:#}", cf.credentials("cf").await.unwrap_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(err.contains("'omnifob t' may have been created"), "{err}");
    assert!(
        err.contains("https://dash.cloudflare.com/acct/api-tokens"),
        "{err}"
    );
    assert!(!err.contains("minted-secret"), "{err}");
    cf.server.verify().await;
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), [""; 0]);
    let kept: Option<serde_json::Value> = store::get("cloudflare/cf/oauth").unwrap();
    assert!(kept.is_some(), "the sign-in went");
}

/// Looking things up recovers from a bad gateway, and a creation turned
/// away with 429 is sent again.
#[tokio::test]
async fn minting_recovers_from_what_is_safe_to_repeat() {
    let cf = SignedIn::new("mint-recovers").await;
    for (verb, at, answer) in [
        (
            "GET",
            "/accounts/acct/tokens/permission_groups",
            ResponseTemplate::new(502),
        ),
        (
            "POST",
            "/accounts/acct/tokens",
            refusal(429, &[971]).insert_header("Retry-After", "0"),
        ),
    ] {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(answer)
            .up_to_n_times(1)
            .expect(1)
            .with_priority(1)
            .mount(&cf.server)
            .await;
    }
    cf.creates(ok(json!({ "id": "new", "value": "minted-secret" })))
        .await;
    cf.credentials("cf").await.unwrap();
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["new"]);
    cf.server.verify().await;
}

#[tokio::test]
async fn a_token_without_a_value_is_deleted() {
    let cf = SignedIn::new("no-value").await;
    cf.creates(ok(json!({ "id": "new", "value": "" }))).await;
    cf.deletes("acct", "new", ok(json!({ "id": "new" })), 1)
        .await;
    let err = format!("{:#}", cf.credentials("cf").await.unwrap_err());
    assert!(err.contains("has been deleted"), "{err}");
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), [""; 0]);
    cf.server.verify().await;
}

/// While it lives, the catalog cannot be replaced: nothing can be created
/// beside it.
#[cfg(unix)]
struct Frozen(PathBuf);

#[cfg(unix)]
impl Frozen {
    fn catalog() -> Self {
        // So that the file, and the directory of the locks, are there.
        cloudflare::update_catalog("cf", |_| {}).unwrap();
        let frozen = Self(paths::state_dir().unwrap());
        frozen.allow(0o500);
        frozen
    }

    fn allow(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[cfg(unix)]
impl Drop for Frozen {
    fn drop(&mut self) {
        self.allow(0o700);
    }
}

/// A token whose ID cannot be stored is deleted at once; when that fails
/// too, the message has the ID.
#[cfg(unix)]
#[tokio::test]
async fn a_token_that_cannot_be_tracked_is_deleted() {
    for (test, answer, outcome) in [
        ("deleted", ok(json!({})), "has been deleted"),
        (
            "refused",
            refusal(403, &[9109]),
            "delete the token new at https://dash.cloudflare.com/acct/api-tokens",
        ),
    ] {
        let cf = SignedIn::new(&format!("untracked-{test}")).await;
        let _frozen = Frozen::catalog();
        cf.creates(ok(json!({ "id": "new", "value": "minted-secret" })))
            .await;
        cf.deletes("acct", "new", answer, 1).await;
        let err = format!("{:#}", cf.credentials("cf").await.unwrap_err());
        assert!(err.contains(outcome), "{err}");
        assert!(!err.contains("minted-secret"), "{err}");
        cf.server.verify().await;
    }
}

/// A catalog that cannot be read cannot track a token, so none is made.
#[tokio::test]
async fn nothing_is_minted_with_an_unreadable_catalog() {
    let cf = SignedIn::new("mint-unreadable").await;
    std::fs::create_dir_all(paths::state_dir().unwrap()).unwrap();
    std::fs::write(SignedIn::catalog_file(), "{ not json").unwrap();
    assert!(cf.credentials("cf").await.is_err());
    assert!(cf.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn revoke_deletes_only_this_profiles_tokens() {
    let cf = SignedIn::new("revoke-profile").await;
    SignedIn::save_catalog(&tracked(&[
        ("cf/acct/workers", "n1"),
        ("cf/acct/workers", "n3"),
        ("cf/acct/dns", "n2"),
    ]));
    for (id, times) in [("n1", 1), ("n2", 0), ("n3", 1)] {
        cf.deletes("acct", id, ok(json!({ "id": id })), times).await;
    }
    let accounts = ["acct".to_string()];
    let n = cloudflare::revoke("cf", cf.config(), Some("cf/acct/workers"), &accounts)
        .await
        .unwrap();
    assert_eq!(n, 2);
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["n2"]);
    cf.server.verify().await;
}

#[tokio::test]
async fn narrow_tokens_carry_ip_conditions_buckets_and_s3_credentials() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path("/cdn-cgi/trace"))
        .respond_with(ResponseTemplate::new(200).set_body_string("fl=1\nip=203.0.113.9\nts=1\n"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        .respond_with(ok(json!([
            { "id": "g-item", "name": "Workers R2 Storage Bucket Item Write", "scopes": ["com.cloudflare.edge.r2.bucket"] }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .respond_with(ok(json!({ "id": "tok-id", "value": "abc" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    let text = format!(
        r#"
        [integrations.cf]
        type = "cloudflare"
        sign_in = "token"
        account_id = "{ACCOUNT}"
        ips = ["198.51.100.0/24"]

        [integrations.cf.templates.backup]
        permissions = ["Workers R2 Storage Bucket Item Edit"]
        r2_buckets = ["logs"]
        s3 = true
        ips = ["current", "2001:db8::/32"]
        "#
    );
    let Integration::Cloudflare(config) = Config::parse(&text)
        .unwrap()
        .integrations
        .remove("cf")
        .unwrap()
    else {
        unreachable!()
    };
    let client = Client::new(server.uri(), "bootstrap");
    let creds = mint(
        &client,
        &config,
        ACCOUNT,
        "backup",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap()
    .credentials()
    .unwrap();

    let body = posted_body(&server.received_requests().await.unwrap(), &base);
    assert_eq!(
        body["condition"],
        json!({ "request_ip": { "in": ["203.0.113.9/32", "2001:db8::/32"] } }),
        "the template's ips replace the integration's, and current is resolved"
    );
    assert_eq!(
        body["policies"][0]["resources"],
        json!({ format!("com.cloudflare.edge.r2.bucket.{ACCOUNT}_default_logs"): "*" })
    );
    assert_eq!(creds.env["AWS_ACCESS_KEY_ID"], "tok-id");
    assert_eq!(
        creds.env["AWS_SECRET_ACCESS_KEY"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(creds.env["CLOUDFLARE_API_TOKEN"], "abc");
}

#[tokio::test]
async fn zone_permissions_are_limited_to_the_templates_zones() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        .respond_with(ok(account_permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "example.com"))
        .and(query_param("account.id", ACCOUNT))
        .respond_with(ok(
            json!([{ "id": "0123456789abcdef0123456789abcdef", "name": "example.com" }]),
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("name", "missing.example"))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .respond_with(ok(json!({ "id": "tok-id", "value": "abc" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;

    let parse = |zones: &str| {
        let text = format!(
            r#"
            [integrations.cf]
            type = "cloudflare"
            sign_in = "token"
            account_id = "{ACCOUNT}"

            [integrations.cf.templates.dns]
            permissions = ["DNS Write", "Workers Scripts Write"]
            zones = [{zones}]
            "#
        );
        match Config::parse(&text)
            .unwrap()
            .integrations
            .remove("cf")
            .unwrap()
        {
            Integration::Cloudflare(c) => c,
            _ => unreachable!(),
        }
    };
    let client = Client::new(server.uri(), "bootstrap");
    // A name is looked up; an ID (in any case) is taken as it is.
    let config = parse(r#""Example.com", "FEDCBA9876543210FEDCBA9876543210""#);
    mint(
        &client,
        &config,
        ACCOUNT,
        "dns",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap();
    let body = posted_body(&server.received_requests().await.unwrap(), &base);
    let resources: Vec<Value> = body["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["resources"].clone())
        .collect();
    assert!(resources.contains(&json!({ format!("com.cloudflare.api.account.{ACCOUNT}"): "*" })));
    assert!(
        resources.contains(&json!({
            "com.cloudflare.api.account.zone.0123456789abcdef0123456789abcdef": "*",
            "com.cloudflare.api.account.zone.fedcba9876543210fedcba9876543210": "*"
        })),
        "{resources:?}"
    );

    let config = parse(r#""missing.example""#);
    let error = mint(
        &client,
        &config,
        ACCOUNT,
        "dns",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("no zone named 'missing.example'"),
        "{error:#}"
    );
}

#[tokio::test]
async fn a_session_makes_the_bootstrap_expire_and_ends_the_previous_one() {
    let server = MockServer::start().await;
    let tokens = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{tokens}/boot")))
        .respond_with(ok(json!({
            "id": "boot", "name": "omnifob bootstrap", "status": "active",
            "policies": [{ "effect": "allow", "resources": {}, "permission_groups": [] }],
            "condition": { "request_ip": { "in": ["198.51.100.0/24"] } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("{tokens}/boot")))
        .respond_with(ok(json!({ "id": "boot" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{tokens}/old-boot")))
        .respond_with(ok(json!({ "id": "old-boot" })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "bootstrap");
    let session = jiff::SignedDuration::from_hours(12);
    let before = Timestamp::now();
    let expires_at = start_session(
        &client,
        &Owner::Account(ACCOUNT.into()),
        "boot",
        session,
        Some("old-boot"),
    )
    .await
    .unwrap();
    assert!(expires_at > before + jiff::SignedDuration::from_mins(719));

    let requests = server.received_requests().await.unwrap();
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    let body: Value = serde_json::from_slice(&put.body).unwrap();
    assert_eq!(body["name"], "omnifob bootstrap");
    assert_eq!(
        body["policies"].as_array().unwrap().len(),
        1,
        "policies are kept"
    );
    assert_eq!(
        body["condition"]["request_ip"]["in"][0], "198.51.100.0/24",
        "an IP filter is kept"
    );
    assert_eq!(
        body["expires_on"]
            .as_str()
            .unwrap()
            .parse::<Timestamp>()
            .unwrap(),
        expires_at
    );
}

/// A signed-in OAuth integration `cf` against a mock, in a context of its
/// own (see [`Scratch`]).
struct SignedIn {
    _scratch: Scratch,
    server: MockServer,
    integration: Integration,
}

impl SignedIn {
    async fn new(test: &str) -> Self {
        Self::start(test, None).await
    }

    /// Like [`SignedIn::new`], with the reply to the request `lose`
    /// (method, path) lost after the server got it.
    async fn losing(test: &str, lose: (&'static str, &'static str)) -> Self {
        Self::start(test, Some(lose)).await
    }

    async fn start(test: &str, lose: Option<(&'static str, &'static str)>) -> Self {
        let server = MockServer::start().await;
        let api = match lose {
            Some(lose) => losing_replies(&server, lose).await,
            None => server.uri(),
        };
        let endpoints = Endpoints {
            cloudflare_api: Some(api),
            ..Default::default()
        };
        let scratch = Scratch::new(&format!("omnifob-cf-{test}"), endpoints);
        let integration =
            Config::parse("[integrations.cf]\ntype = \"cloudflare\"\nclient_id = \"x\"\n")
                .unwrap()
                .integrations
                .remove("cf")
                .unwrap();
        let cf = Self {
            _scratch: scratch,
            server,
            integration,
        };
        cf.sign_in();
        cf
    }

    /// Stores a browser sign-in that is still valid, so no refresh is
    /// attempted.
    fn sign_in(&self) {
        store::set(
            "cloudflare/cf/oauth",
            &json!({
                "access_token": "oauth-access",
                "expires_at": Timestamp::now() + jiff::SignedDuration::from_hours(1),
                "refresh_token": null,
                "scopes": [],
                "client_id": "x",
            }),
        )
        .unwrap();
    }

    fn catalog_file() -> PathBuf {
        paths::state_dir().unwrap().join("cloudflare.cf.json")
    }

    fn save_catalog(catalog: &Catalog) {
        std::fs::create_dir_all(paths::state_dir().unwrap()).unwrap();
        std::fs::write(
            Self::catalog_file(),
            serde_json::to_string(catalog).unwrap(),
        )
        .unwrap();
    }

    fn load_catalog() -> Option<Catalog> {
        let text = std::fs::read_to_string(Self::catalog_file()).ok()?;
        Some(serde_json::from_str(&text).unwrap())
    }

    fn config(&self) -> &CloudflareConfig {
        let Integration::Cloudflare(config) = &self.integration else {
            unreachable!()
        };
        config
    }

    /// Answers a request for the token `id` of `account`.
    async fn finds(&self, account: &str, id: &str, response: ResponseTemplate, times: u64) {
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account}/tokens/{id}")))
            .and(header("authorization", "Bearer oauth-access"))
            .respond_with(response)
            .expect(times)
            .mount(&self.server)
            .await;
    }

    /// `account` has no token `id`.
    async fn lacks(&self, account: &str, id: &str) {
        self.deletes(account, id, refusal(404, &[1003]), 1).await;
        self.finds(account, id, refusal(404, &[1003]), 1).await;
    }

    async fn deletes(&self, account: &str, id: &str, response: ResponseTemplate, times: u64) {
        Mock::given(method("DELETE"))
            .and(path(format!("/accounts/{account}/tokens/{id}")))
            .respond_with(response)
            .expect(times)
            .mount(&self.server)
            .await;
    }
}

fn refusal(status: u16, codes: &[i64]) -> ResponseTemplate {
    let errors: Vec<Value> = codes
        .iter()
        .map(|code| json!({ "code": code, "message": format!("error {code}") }))
        .collect();
    ResponseTemplate::new(status).set_body_json(json!({
        "success": false, "errors": errors, "messages": [], "result": null
    }))
}

fn token(id: &str, owner: Owner, expires_at: &str) -> MintedToken {
    MintedToken {
        id: id.into(),
        owner: Some(owner),
        expires_at: Some(expires_at.parse().unwrap()),
    }
}

const PAST: &str = "2026-01-01T00:00:00Z";
const FUTURE: &str = "2099-01-01T00:00:00Z";

/// The IDs a catalog tracks, by profile.
fn ids(catalog: &Catalog) -> Vec<&str> {
    let tokens = catalog.minted.values().flatten();
    tokens.map(|t| t.id.as_str()).collect()
}

/// A catalog of live tokens, each in the account its profile ID names.
fn tracked(entries: &[(&str, &str)]) -> Catalog {
    let mut catalog = Catalog::default();
    for (profile, id) in entries {
        let account = profile.split('/').nth(1).unwrap();
        let owner = Owner::Account(account.into());
        catalog.track(profile, token(id, owner, FUTURE));
    }
    catalog
}

#[tokio::test]
async fn logout_under_oauth_revokes_the_minted_tokens_of_every_account() {
    let cf = SignedIn::new("logout-all").await;
    SignedIn::save_catalog(&tracked(&[
        ("cf/acct-a/workers", "a1"),
        ("cf/acct-b/workers", "b1"),
        // Deleted outside omnifob.
        ("cf/acct-b/dns-edit", "gone"),
    ]));
    for (account, id) in [("acct-a", "a1"), ("acct-b", "b1")] {
        cf.deletes(account, id, ok(json!({ "id": id })), 1).await;
    }
    cf.lacks("acct-b", "gone").await;

    // `acct-b` is no longer among the known accounts: the tokens minted
    // there say where they are.
    let deleted = providers::revoke_all("cf", &cf.integration, &["acct-a".to_string()])
        .await
        .unwrap();
    assert_eq!(deleted, 2, "the one already gone is not counted");
    let saved = SignedIn::load_catalog().unwrap();
    assert!(saved.minted.is_empty(), "{:?}", saved.minted);

    assert!(cloudflare::logout("cf").unwrap());
    assert!(
        SignedIn::load_catalog().is_none(),
        "nothing left to remember"
    );
    cf.server.verify().await;
}

#[tokio::test]
async fn logout_goes_on_past_a_token_that_fails_and_remembers_it() {
    let cf = SignedIn::new("logout-partial").await;
    let mut catalog = tracked(&[
        ("cf/acct-a/workers", "a1"),
        ("cf/acct-a/dns-edit", "a2"),
        ("cf/acct-b/workers", "b1"),
    ]);
    catalog.user_tag = Some("tag".into());
    SignedIn::save_catalog(&catalog);
    cf.deletes("acct-a", "a1", refusal(403, &[9109]), 1).await;
    cf.finds("acct-a", "a1", ok(json!({ "id": "a1" })), 1).await;
    cf.deletes("acct-a", "a2", ok(json!({ "id": "a2" })), 1)
        .await;
    cf.deletes("acct-b", "b1", ok(json!({ "id": "b1" })), 1)
        .await;

    let err = providers::revoke_all("cf", &cf.integration, &[])
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("error 9109"), "{err:#}");
    cf.server.verify().await;

    // Only the token that could not be deleted is still tracked, and signing
    // out keeps that, so a later sign-in can delete it.
    assert!(cloudflare::logout("cf").unwrap());
    let kept = SignedIn::load_catalog().unwrap();
    assert_eq!(kept, tracked(&[("cf/acct-a/workers", "a1")]));

    cf.server.reset().await;
    cf.sign_in();
    cf.deletes("acct-a", "a1", ok(json!({ "id": "a1" })), 1)
        .await;
    let deleted = providers::revoke_all("cf", &cf.integration, &[]).await;
    assert_eq!(deleted.unwrap(), 1);
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), [""; 0]);
}

/// Only 404 with error 1003 alone, for the token's own path, says that a
/// token is gone. After anything else it stays tracked.
#[tokio::test]
async fn a_token_is_forgotten_only_when_the_api_says_it_is_gone() {
    let html = ResponseTemplate::new(404).set_body_string("<html>not found</html>");
    for (name, answer) in [
        ("routing", refusal(404, &[7003])),
        ("mixed", refusal(404, &[1003, 7003])),
        ("other", refusal(404, &[1000])),
        ("no-code", refusal(404, &[])),
        ("status", refusal(400, &[1003])),
        ("unauthorized", refusal(403, &[10000])),
        ("permission", refusal(403, &[9109])),
        ("not-json", html),
    ] {
        let cf = SignedIn::new(&format!("ambiguous-{name}")).await;
        let mut catalog = tracked(&[("cf/acct/workers", "t1"), ("cf/acct/workers", "t2")]);
        // Expired or not makes no difference for an account's token.
        catalog.minted.get_mut("cf/acct/workers").unwrap()[0].expires_at =
            Some(PAST.parse().unwrap());
        SignedIn::save_catalog(&catalog);
        Mock::given(path("/accounts/acct/tokens/t1"))
            .respond_with(answer)
            .mount(&cf.server)
            .await;
        cf.deletes("acct", "t2", ok(json!({ "id": "t2" })), 1).await;
        let revoked = providers::revoke_all("cf", &cf.integration, &[]).await;
        assert!(revoked.is_err(), "{name}");
        assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["t1"], "{name}");

        // Clears up once the API says so.
        cf.server.reset().await;
        cf.sign_in();
        cf.lacks("acct", "t1").await;
        assert_eq!(
            cloudflare::cleanup("cf", cf.config(), &[]).await.unwrap(),
            0
        );
        assert_eq!(ids(&SignedIn::load_catalog().unwrap()), [""; 0], "{name}");
    }
}

/// How the API answers for a user's token that does not exist is not known,
/// so one stays tracked until it would have expired.
#[tokio::test]
async fn a_users_token_not_found_is_kept_until_it_expires() {
    let cf = SignedIn::new("user-not-found").await;
    let mut catalog = Catalog::default();
    catalog.track("cf/a/t", token("live", Owner::User, FUTURE));
    catalog.track("cf/a/t", token("over", Owner::User, PAST));
    SignedIn::save_catalog(&catalog);
    Mock::given(wiremock::matchers::any())
        .respond_with(refusal(404, &[1003]))
        .mount(&cf.server)
        .await;
    assert!(
        providers::revoke_all("cf", &cf.integration, &[])
            .await
            .is_err()
    );
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["live"]);
}

/// Other processes keep minting while a bulk revocation talks to the API.
#[tokio::test]
async fn a_token_minted_during_a_revocation_stays_tracked() {
    let cf = SignedIn::new("revoke-race").await;
    SignedIn::save_catalog(&tracked(&[("cf/acct/workers", "before")]));
    let answer = ok(json!({ "id": "before" })).set_delay(std::time::Duration::from_millis(500));
    cf.deletes("acct", "before", answer, 1).await;
    let mint = async {
        while cf.server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let meanwhile = tracked(&[("cf/acct/workers", "meanwhile")]);
        cloudflare::update_catalog("cf", |c| {
            let new = meanwhile.minted["cf/acct/workers"][0].clone();
            c.track("cf/acct/workers", new);
        })
        .unwrap();
    };
    let (deleted, ()) = tokio::join!(providers::revoke_all("cf", &cf.integration, &[]), mint);
    assert_eq!(deleted.unwrap(), 1);
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["meanwhile"]);
    // Nor does signing out forget it.
    assert!(cloudflare::logout("cf").unwrap());
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["meanwhile"]);
}

/// Signing out stores the catalog anew with the IDs alone. When that fails,
/// the whole catalog stays rather than nothing.
#[cfg(unix)]
#[tokio::test]
async fn signing_out_keeps_the_catalog_when_it_cannot_be_reduced() {
    let _cf = SignedIn::new("logout-unsaved").await;
    let file = SignedIn::catalog_file();
    cloudflare::update_catalog("cf", |c| {
        *c = tracked(&[("cf/acct/workers", "t1")]);
        c.user_tag = Some("t".into());
    })
    .unwrap();
    let whole = std::fs::read_to_string(&file).unwrap();
    let frozen = Frozen::catalog();
    assert!(cloudflare::update_catalog("cf", |c| c.user_tag = None).is_err());
    cloudflare::logout("cf").unwrap();
    drop(frozen);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), whole);
}

/// Names that differ only in case each have their catalog, and what a
/// release before 0.29 kept in one file for both goes to its owner.
#[tokio::test]
async fn names_that_differ_in_case_never_share_tokens() {
    let _cf = SignedIn::new("catalog-case").await;
    let state = paths::state_dir().unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let earlier = state.join("cloudflare-Cf.json");
    let both = tracked(&[("Cf/acct/workers", "upper"), ("cf/acct/workers", "lower")]);
    let ids = |file: &std::path::Path| -> Vec<String> {
        let catalog: Catalog =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        catalog
            .minted
            .into_values()
            .flatten()
            .map(|t| t.id)
            .collect()
    };
    let write = || std::fs::write(&earlier, serde_json::to_string(&both).unwrap()).unwrap();

    write();
    cloudflare::update_catalog("Cf", |c| {
        c.track(
            "Cf/acct/workers",
            token("new", Owner::Account("acct".into()), PAST),
        );
    })
    .unwrap();
    let own = state.join("cloudflare.%43f.json");
    assert_eq!(ids(&own), ["upper", "new"]);
    assert_eq!(ids(&earlier), ["lower"], "left for its owner");

    // A case-insensitive volume may expose the shared file under the
    // lowercase spelling. Exercise that read order on every platform.
    std::fs::remove_file(&earlier).unwrap();
    let lower = state.join("cloudflare-cf.json");
    std::fs::write(&lower, serde_json::to_string(&both).unwrap()).unwrap();
    cloudflare::update_catalog("cf", |catalog| {
        assert_eq!(catalog.minted.len(), 1);
        assert!(catalog.minted.contains_key("cf/acct/workers"));
    })
    .unwrap();
    assert_eq!(ids(&lower), ["upper"]);
    assert_eq!(ids(&SignedIn::catalog_file()), ["lower"]);
    std::fs::remove_file(&lower).unwrap();
    std::fs::remove_file(SignedIn::catalog_file()).unwrap();

    // A rename that only changes the case, also from the earlier file.
    std::fs::remove_file(&own).unwrap();
    let alone = tracked(&[("Cf/acct/workers", "upper")]);
    std::fs::write(&earlier, serde_json::to_string(&alone).unwrap()).unwrap();
    cloudflare::rename_catalog("Cf", "cf").unwrap();
    assert_eq!(ids(&state.join("cloudflare.cf.json")), ["upper"]);
    assert!(!own.exists());
    cloudflare::rename_catalog("cf", "Cf").unwrap();
    assert_eq!(ids(&own), ["upper"]);
    assert!(!state.join("cloudflare.cf.json").exists());

    std::fs::remove_file(&own).unwrap();
    write();
    cloudflare::forget_catalog("Cf");
    assert!(!own.exists());
    assert_eq!(ids(&earlier), ["lower"]);
}

#[tokio::test]
async fn sync_under_oauth_prunes_expired_tokens_of_every_account() {
    let cf = SignedIn::new("cleanup-all").await;
    let mut catalog = tracked(&[("cf/acct-a/workers", "a1")]);
    for id in ["b1", "gone"] {
        let expired = token(id, Owner::Account("acct-b".into()), PAST);
        catalog.track("cf/acct-b/workers", expired);
    }
    SignedIn::save_catalog(&catalog);
    cf.deletes("acct-a", "a1", ok(json!({ "id": "a1" })), 0)
        .await;
    cf.deletes("acct-b", "b1", ok(json!({ "id": "b1" })), 1)
        .await;
    cf.lacks("acct-b", "gone").await;

    let accounts = ["acct-a".to_string(), "acct-b".to_string()];
    let deleted = cloudflare::cleanup("cf", cf.config(), &accounts)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    cf.server.verify().await;
    assert_eq!(
        ids(&SignedIn::load_catalog().unwrap()),
        ["a1"],
        "the live token stays tracked; the pruned and the missing ones are forgotten"
    );
}

/// Releases before 0.29 tracked IDs alone. A sync finds out the rest, and an
/// ID no account has stays: the sign-in may not reach its account any more.
#[tokio::test]
async fn tokens_tracked_by_id_alone_are_completed_or_kept() {
    let cf = SignedIn::new("bare-ids").await;
    let file = SignedIn::catalog_file();
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(
        &file,
        r#"{"user_tag":null,"minted":{"cf/b/t":["live","over","unseen"]}}"#,
    )
    .unwrap();
    let accounts = ["acct-a".to_string(), "acct-b".to_string()];
    for id in ["live", "over", "unseen"] {
        cf.finds("acct-a", id, refusal(404, &[1003]), 1).await;
    }
    cf.finds("acct-b", "unseen", refusal(404, &[1003]), 1).await;
    for (id, expires_on) in [("live", FUTURE), ("over", PAST)] {
        let found = ok(json!({ "id": id, "expires_on": expires_on }));
        cf.finds("acct-b", id, found, 1).await;
    }
    cf.deletes("acct-b", "over", ok(json!({ "id": "over" })), 1)
        .await;
    let err = cloudflare::cleanup("cf", cf.config(), &accounts)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("unseen"), "{err:#}");
    cf.server.verify().await;
    let saved = SignedIn::load_catalog().unwrap();
    assert_eq!(ids(&saved), ["live", "unseen"]);
    let live = token("live", Owner::Account("acct-b".into()), FUTURE);
    assert_eq!(saved.minted["cf/b/t"][0], live);

    // Revoking everything reports the one it cannot place, and deletes it
    // once its account is back.
    cf.server.reset().await;
    cf.sign_in();
    cf.deletes("acct-b", "live", ok(json!({ "id": "live" })), 1)
        .await;
    cf.lacks("acct-a", "unseen").await;
    let visible = ["acct-a".to_string()];
    let err = providers::revoke_all("cf", &cf.integration, &visible)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("unseen"), "{err:#}");
    assert_eq!(ids(&SignedIn::load_catalog().unwrap()), ["unseen"]);
    cf.server.reset().await;
    cf.deletes("acct-c", "unseen", ok(json!({ "id": "unseen" })), 1)
        .await;
    let accounts = ["acct-c".to_string()];
    let deleted = providers::revoke_all("cf", &cf.integration, &accounts).await;
    assert_eq!(deleted.unwrap(), 1);
}

#[tokio::test]
async fn each_account_keeps_its_own_permission_groups() {
    let server = MockServer::start().await;
    for account in ["acct-a", "acct-b"] {
        let base = format!("/accounts/{account}/tokens");
        // Fetched once per account, then served from the catalog.
        Mock::given(method("GET"))
            .and(path(format!("{base}/permission_groups")))
            .respond_with(ok(account_permission_groups()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(base.clone()))
            .respond_with(ok(json!({ "id": "new", "value": "secret" })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(base))
            .respond_with(ok(json!([])))
            .mount(&server)
            .await;
    }
    let client = Client::new(server.uri(), "bootstrap");
    let config = config("account", r#""Zone Read""#);
    let mut catalog = Catalog::default();
    for account in ["acct-a", "acct-b", "acct-a", "acct-b"] {
        mint(&client, &config, account, "t", now(), &mut catalog)
            .await
            .unwrap();
    }
    let keys: Vec<_> = catalog.permission_groups.keys().cloned().collect();
    assert_eq!(keys, ["account/acct-a", "account/acct-b"]);
}

#[tokio::test]
async fn an_answer_that_is_not_json_is_described() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user/tokens/permission_groups"))
        .respond_with(
            ResponseTemplate::new(502)
                .set_body_string("<html>\n<title>502 Bad Gateway</title>\n</html>"),
        )
        .mount(&server)
        .await;
    let err = Client::new(server.uri(), "bootstrap")
        .permission_groups(omnifob_core::config::CloudflareTokenType::User, ACCOUNT)
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("502"), "{msg}");
    assert!(msg.contains("an HTML page of 45 bytes"), "{msg}");
    assert!(!msg.contains("<title>"), "{msg}");
}

/// The answer to a mint holds the new token even when omnifob cannot read it.
#[tokio::test]
async fn a_malformed_mint_answer_does_not_show_the_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/accounts/acct/tokens/permission_groups"))
        .respond_with(ok(permission_groups()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/accounts/acct/tokens"))
        .respond_with(ok(
            json!({ "id": "new", "value": { "token": "sentinel-7f3a" } }),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let minted = mint(
        &Client::new(server.uri(), "bootstrap"),
        &config("account", r#""Zone Read""#),
        "acct",
        "t",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap();
    let err = minted.credentials().unwrap_err();
    let msg = format!("{err:#} {err:?} {minted:?}");
    // Not printed on failure: the message may hold the token.
    assert!(!msg.contains("sentinel"), "the token is in the error");
    assert!(msg.contains("did not return its value"));
}

#[tokio::test]
async fn renaming_files_the_minted_tokens_under_the_new_name_and_back() {
    let _cf = SignedIn::new("rename").await;
    let original = tracked(&[("cf/acct/workers", "w1"), ("cf/acct/dns", "d1")]);
    SignedIn::save_catalog(&original);

    cloudflare::rename_catalog("cf", "cf2").unwrap();
    assert!(!SignedIn::catalog_file().exists());
    let moved: Catalog = serde_json::from_str(
        &std::fs::read_to_string(paths::state_dir().unwrap().join("cloudflare.cf2.json")).unwrap(),
    )
    .unwrap();
    let keys: Vec<_> = moved.minted.keys().cloned().collect();
    assert_eq!(keys, ["cf2/acct/dns", "cf2/acct/workers"]);

    // As `fob rename` rolls back when the config cannot be written.
    cloudflare::rename_catalog("cf2", "cf").unwrap();
    assert_eq!(SignedIn::load_catalog().unwrap().minted, original.minted);
    // Nothing to move is no error.
    cloudflare::rename_catalog("none", "other").unwrap();
}

#[tokio::test]
async fn concurrent_catalog_updates_keep_every_tracked_token() {
    let _cf = SignedIn::new("concurrent").await;
    SignedIn::save_catalog(&Catalog::default());
    let threads: Vec<_> = (0..8)
        .map(|i| {
            // A thread starts outside the test's context.
            let context = omnifob_core::Context::current();
            std::thread::spawn(move || {
                let _context = context.enter();
                for j in 0..10 {
                    cloudflare::update_catalog("cf", |c| {
                        let new = token(&format!("id-{i}-{j}"), Owner::User, FUTURE);
                        c.track(&format!("cf/acct/t{i}"), new);
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let catalog = SignedIn::load_catalog().unwrap();
    assert_eq!(catalog.minted.values().flatten().count(), 80);
}

#[tokio::test]
async fn an_unreadable_catalog_is_never_replaced() {
    let _cf = SignedIn::new("unreadable").await;
    std::fs::create_dir_all(paths::state_dir().unwrap()).unwrap();
    std::fs::write(SignedIn::catalog_file(), "{ not json").unwrap();
    let err = cloudflare::update_catalog("cf", |c| {
        c.track("cf/a/t", token("x", Owner::User, FUTURE));
    })
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("delete it to start over"),
        "{err:#}"
    );
    assert_eq!(
        std::fs::read_to_string(SignedIn::catalog_file()).unwrap(),
        "{ not json",
        "left as it was"
    );
    assert!(cloudflare::rename_catalog("cf", "cf2").is_err());
    assert!(SignedIn::catalog_file().exists());
}

#[tokio::test]
async fn discovery_reads_every_page_of_accounts() {
    let cf = SignedIn::new("account-pages").await;
    for (page, id) in [("1", "acct-a"), ("2", "acct-b")] {
        let answer = ResponseTemplate::new(200).set_body_json(json!({
            "success": true, "errors": [], "messages": [],
            "result": [{ "id": id, "name": id }],
            "result_info": { "page": 1, "total_pages": 2 }
        }));
        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(query_param("page", page))
            .respond_with(answer)
            .expect(1)
            .mount(&cf.server)
            .await;
    }
    let profiles = cloudflare::discover("cf", cf.config()).await.unwrap();
    for account in ["acct-a", "acct-b"] {
        assert!(profiles.iter().any(|p| p.id.contains(account)), "{account}");
    }
}

/// Cloudflare's numbered pages end at the total, an empty page, or a page
/// not full when there is no total. A server that ignores `page` is found
/// out, and an account on two pages is listed once.
#[tokio::test]
async fn an_account_listing_ends_or_fails() {
    let accounts = |ids: std::ops::Range<u32>| -> Vec<Value> {
        ids.map(|i| json!({ "id": format!("acct-{i}"), "name": format!("acct-{i}") }))
            .collect()
    };
    let total = |n: u32| json!({ "total_pages": n });
    // The pages answered, the last one for every page after it, and how many
    // accounts come of how many requests.
    for (case, pages, found, requests) in [
        (
            "overlapping, with a growing total",
            vec![
                (accounts(0..50), total(2)),
                (accounts(49..99), total(3)),
                (accounts(99..100), total(3)),
            ],
            Some(100),
            3,
        ),
        (
            "fewer than the total says",
            vec![(accounts(0..50), total(9)), (vec![], total(9))],
            Some(50),
            2,
        ),
        (
            "no total",
            vec![(accounts(0..50), json!({})), (accounts(50..60), json!({}))],
            Some(60),
            2,
        ),
        (
            "no total, and no pages",
            vec![(accounts(0..50), json!({}))],
            Some(50),
            2,
        ),
        (
            "the same page for ever",
            vec![(accounts(0..50), total(9))],
            None,
            2,
        ),
    ] {
        let cf = SignedIn::new("account-listing").await;
        for (i, (accounts, info)) in pages.iter().enumerate() {
            let body = json!({
                "success": true, "errors": [], "messages": [],
                "result": accounts, "result_info": info,
            });
            let mock = Mock::given(method("GET"))
                .and(path("/accounts"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .with_priority(i as u8 + 1);
            match i + 1 == pages.len() {
                true => mock.mount(&cf.server).await,
                false => mock.up_to_n_times(1).mount(&cf.server).await,
            }
        }
        let listed = cloudflare::discover("cf", cf.config()).await;
        match found {
            Some(count) => {
                let reads = listed.unwrap();
                let reads = reads.iter().filter(|p| p.id.ends_with("/read")).count();
                assert_eq!(reads, count, "{case}");
            }
            None => {
                let error = format!("{:#}", listed.unwrap_err());
                assert!(error.contains("did not finish"), "{case}: {error}");
            }
        }
        let asked = cf.server.received_requests().await.unwrap();
        let asked = asked.iter().filter(|r| r.url.path() == "/accounts").count();
        assert_eq!(asked, requests, "{case}");
    }
}

/// Accounts whose names slug alike keep their profiles apart with their IDs,
/// every template of an account moving together.
#[tokio::test]
async fn accounts_named_alike_get_their_ids() {
    let cf = SignedIn::new("named-alike").await;
    Mock::given(method("GET"))
        .and(path("/accounts"))
        .respond_with(ok(json!([
            { "id": "aaa", "name": "Acme (EU)" },
            { "id": "bbb", "name": "ACME EU" },
            { "id": "ccc", "name": "Other" }
        ])))
        .mount(&cf.server)
        .await;
    let Integration::Cloudflare(config) = &cf.integration else {
        unreachable!()
    };
    let profiles = cloudflare::discover("cf", config).await.unwrap();
    let ids: Vec<&str> = profiles
        .iter()
        .filter(|p| p.id.ends_with("/read"))
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "cf/acme-eu-aaa/read",
            "cf/acme-eu-bbb/read",
            "cf/other/read"
        ]
    );
    let mut all: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
    let count = all.len();
    all.dedup();
    assert_eq!(all.len(), count, "no two profiles share an id");
    assert!(profiles.iter().all(|p| !p.id.starts_with("cf/acme-eu/")));
}

/// Signing in with another token never deletes the previous one when it had
/// no session: that token is the user's own, made in the dashboard.
#[tokio::test]
async fn a_new_sign_in_keeps_the_users_own_token() {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        cloudflare_api: Some(server.uri()),
        ..Default::default()
    };
    let _scratch = Scratch::new("omnifob-cf-own-token", endpoints);
    for token in ["first", "second"] {
        Mock::given(method("GET"))
            .and(path("/user/tokens/verify"))
            .and(header("authorization", format!("Bearer {token}").as_str()))
            .respond_with(ok(json!({ "id": token, "status": "active" })))
            .mount(&server)
            .await;
    }
    Mock::given(method("DELETE"))
        .respond_with(ok(json!({})))
        .expect(0)
        .mount(&server)
        .await;
    // The second sign-in starts a session, which edits its own token.
    Mock::given(method("GET"))
        .and(path("/user/tokens/second"))
        .respond_with(ok(json!({
            "id": "second", "name": "mine", "status": "active", "policies": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/user/tokens/second"))
        .respond_with(ok(json!({ "id": "second" })))
        .mount(&server)
        .await;
    let config = config("user", r#""Workers Scripts Write""#);
    cloudflare::login("cf", &config, "first").await.unwrap();
    let Integration::Cloudflare(with_session) = Config::parse(
        "[integrations.cf]\ntype = \"cloudflare\"\nsign_in = \"token\"\nsession = \"8h\"\n",
    )
    .unwrap()
    .integrations
    .remove("cf")
    .unwrap() else {
        unreachable!()
    };
    let expires = cloudflare::login("cf", &with_session, "second")
        .await
        .unwrap();
    assert!(expires.is_some());
    assert_eq!(
        store::get::<String>("cloudflare/cf/bootstrap")
            .unwrap()
            .as_deref(),
        Some("second")
    );
}

/// `login` verifies the bootstrap token before storing it, records its
/// ID, and keeps nothing for a token Cloudflare refuses or calls inactive.
#[tokio::test]
async fn login_verifies_the_bootstrap_token_before_storing_it() {
    let server = MockServer::start().await;
    let _scratch = Scratch::new(
        "omnifob-cf-login",
        Endpoints {
            cloudflare_api: Some(server.uri()),
            ..Default::default()
        },
    );
    let verify = format!("/accounts/{ACCOUNT}/tokens/verify");
    Mock::given(method("GET"))
        .and(path(verify.clone()))
        .and(header("authorization", "Bearer good"))
        .respond_with(ok(json!({ "id": "boot-1", "status": "active" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(verify.clone()))
        .and(header("authorization", "Bearer paused"))
        .respond_with(ok(json!({ "id": "boot-2", "status": "disabled" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(verify))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "success": false,
            "errors": [{ "code": 1000, "message": "Invalid API Token" }],
        })))
        .mount(&server)
        .await;
    let config = config("account", r#""Workers Scripts Write""#);
    for refused in ["bad", "paused"] {
        let err = cloudflare::login("cf", &config, refused).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("the token was rejected"),
            "{err:#}"
        );
        assert!(!cloudflare::has_bootstrap_token("cf").unwrap());
    }
    // Pasted with a newline, stored without it.
    let expires = cloudflare::login("cf", &config, "good\n").await.unwrap();
    assert_eq!(expires, None, "no session configured");
    assert!(cloudflare::has_bootstrap_token("cf").unwrap());
    assert_eq!(
        store::get::<String>("cloudflare/cf/bootstrap")
            .unwrap()
            .as_deref(),
        Some("good")
    );
}

/// `revoke_token` deletes the one token with the stored bootstrap token
/// and stops tracking it, leaving the profile's other tokens tracked.
#[tokio::test]
async fn revoke_token_deletes_one_token_and_untracks_it() {
    let server = MockServer::start().await;
    let _scratch = Scratch::new(
        "omnifob-cf-revoke-token",
        Endpoints {
            cloudflare_api: Some(server.uri()),
            ..Default::default()
        },
    );
    let tokens = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{tokens}/verify")))
        .respond_with(ok(json!({ "id": "boot-1", "status": "active" })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{tokens}/tok-1")))
        .and(header("authorization", "Bearer boot"))
        .respond_with(ok(json!({ "id": "tok-1" })))
        .expect(1)
        .mount(&server)
        .await;
    let config = config("account", r#""Workers Scripts Write""#);
    cloudflare::login("cf", &config, "boot").await.unwrap();
    cloudflare::update_catalog("cf", |c| {
        c.minted = tracked(&[("cf/acct123/t", "tok-1"), ("cf/acct123/t", "tok-2")]).minted;
    })
    .unwrap();
    let revoke = || cloudflare::revoke_token("cf", &config, ACCOUNT, "tok-1");
    assert!(revoke().await.unwrap());
    // Once more, as when something else has deleted it already.
    Mock::given(path(format!("{tokens}/tok-1")))
        .respond_with(refusal(404, &[1003]))
        .with_priority(1)
        .mount(&server)
        .await;
    assert!(!revoke().await.unwrap());
    // Revoking the profile now deletes only the token still tracked;
    // `tok-1` is expected to be deleted once in all.
    Mock::given(method("DELETE"))
        .and(path(format!("{tokens}/tok-2")))
        .respond_with(ok(json!({ "id": "tok-2" })))
        .expect(1)
        .mount(&server)
        .await;
    let deleted = cloudflare::revoke("cf", &config, Some("cf/acct123/t"), &[])
        .await
        .unwrap();
    assert_eq!(deleted, 1);
}

/// A bucket in a jurisdiction is named with it in the policy, and its S3
/// credentials point at that jurisdiction's endpoint.
#[tokio::test]
async fn r2_buckets_in_a_jurisdiction_get_its_endpoint() {
    let server = MockServer::start().await;
    let base = format!("/accounts/{ACCOUNT}/tokens");
    Mock::given(method("GET"))
        .and(path(format!("{base}/permission_groups")))
        .respond_with(ok(json!([
            { "id": "g-item", "name": "Workers R2 Storage Bucket Item Write", "scopes": ["com.cloudflare.edge.r2.bucket"] }
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(base.clone()))
        .respond_with(ok(json!({ "id": "tok-id", "value": "abc" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(base.clone()))
        .respond_with(ok(json!([])))
        .mount(&server)
        .await;
    let text = format!(
        r#"
        [integrations.cf]
        type = "cloudflare"
        sign_in = "token"
        account_id = "{ACCOUNT}"

        [integrations.cf.templates.backup]
        permissions = ["Workers R2 Storage Bucket Item Write"]
        r2_buckets = ["eu/backups", "eu/logs"]
        s3 = true
        "#
    );
    let Integration::Cloudflare(config) = Config::parse(&text)
        .unwrap()
        .integrations
        .remove("cf")
        .unwrap()
    else {
        unreachable!()
    };
    let client = Client::new(server.uri(), "bootstrap");
    let creds = mint(
        &client,
        &config,
        ACCOUNT,
        "backup",
        now(),
        &mut Catalog::default(),
    )
    .await
    .unwrap()
    .credentials()
    .unwrap();
    let body = posted_body(&server.received_requests().await.unwrap(), &base);
    assert_eq!(
        body["policies"][0]["resources"],
        json!({
            format!("com.cloudflare.edge.r2.bucket.{ACCOUNT}_eu_backups"): "*",
            format!("com.cloudflare.edge.r2.bucket.{ACCOUNT}_eu_logs"): "*",
        })
    );
    assert_eq!(
        creds.env["AWS_ENDPOINT_URL_S3"],
        format!("https://{ACCOUNT}.eu.r2.cloudflarestorage.com")
    );
}
