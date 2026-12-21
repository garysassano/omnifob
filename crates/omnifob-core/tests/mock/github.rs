//! GitHub integrations against a mock of the REST API: what a sign-in
//! stores, what a sync records, what a check reports, and which account
//! answers git. Tokens go to an in-memory store, never the keychain.

use crate::support::Scratch;
use omnifob_core::config::{Config, GitHubConfig, Integration};
use omnifob_core::providers::github::{self, GitChoice};
use omnifob_core::{Endpoints, Error, Target, store};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup() -> (Scratch, MockServer) {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        github_api: Some(server.uri()),
        ..Default::default()
    };
    (Scratch::new("omnifob-github-test", endpoints), server)
}

fn config(text: &str) -> Config {
    Config::parse(text).unwrap()
}

fn github(config: &Config, name: &str) -> GitHubConfig {
    match config.integration(name).unwrap() {
        Integration::GitHub(c) => c.clone(),
        _ => unreachable!(),
    }
}

/// `/user` answers `login` (with `scopes` as `X-OAuth-Scopes` unless
/// `None`) to the bearer token `token`.
async fn user(server: &MockServer, token: &str, login: &str, scopes: Option<&str>) {
    let mut response =
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "login": login, "id": 1 }));
    if let Some(scopes) = scopes {
        response = response.insert_header("X-OAuth-Scopes", scopes);
    }
    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("Authorization", format!("Bearer {token}").as_str()))
        .and(header("X-GitHub-Api-Version", "2022-11-28"))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn status(server: &MockServer, token: &str, status: u16) {
    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("Authorization", format!("Bearer {token}").as_str()))
        .respond_with(ResponseTemplate::new(status))
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_sign_in_stores_the_token_with_its_account() {
    let (_scratch, server) = setup().await;
    user(
        &server,
        "tok-1",
        "Octocat",
        Some("repo, read:org, gist, workflow"),
    )
    .await;
    let config = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let gh = github(&config, "gh");

    assert!(!github::is_signed_in("gh").unwrap());
    let account = github::login("gh", &gh, " tok-1\n").await.unwrap();
    assert_eq!(account.login, "Octocat");
    assert_eq!(
        account.describe(),
        "Octocat with scopes repo, read:org, gist, workflow"
    );
    assert!(github::is_signed_in("gh").unwrap());

    let creds = github::credentials("gh", &gh).await.unwrap();
    assert_eq!(creds.env["GH_TOKEN"], "tok-1");
    assert_eq!(creds.env["GITHUB_TOKEN"], "tok-1");
    assert_eq!(creds.expires_at, None);

    assert_eq!(
        github::check("gh", &gh).await.unwrap(),
        "signed in as Octocat with scopes repo, read:org, gist, workflow"
    );
    assert!(github::logout("gh").unwrap());
    assert!(matches!(
        github::credentials("gh", &gh).await,
        Err(Error::NeedsLogin { .. })
    ));
}

#[tokio::test]
async fn a_token_for_another_account_than_username_is_refused() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-2", "someone-else", None).await;
    let config = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let gh = github(&config, "gh");

    let error = github::login("gh", &gh, "tok-2").await.unwrap_err();
    assert!(
        format!("{error:#}").contains(
            "the token belongs to someone-else, but 'gh' signs in as octocat; sign in as octocat, or change `username`"
        ),
        "{error:#}"
    );
    assert!(!github::is_signed_in("gh").unwrap());
}

#[tokio::test]
async fn a_changed_username_asks_for_a_new_sign_in() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-3", "octocat", None).await;
    let before = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    github::login("gh", &github(&before, "gh"), "tok-3")
        .await
        .unwrap();

    let after = config("[integrations.gh]\ntype = \"github\"\nusername = \"monalisa\"\n");
    let error = github::credentials("gh", &github(&after, "gh"))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains(
            "the token stored for 'gh' belongs to octocat, but its config now names monalisa"
        ),
        "{error}"
    );
}

#[tokio::test]
async fn refused_tokens_say_why() {
    let (_scratch, server) = setup().await;
    status(&server, "revoked", 401).await;
    status(&server, "app-token", 403).await;
    status(&server, "busy", 503).await;
    let config = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let gh = github(&config, "gh");

    for (token, expected) in [
        ("revoked", "the token was rejected (401 from GitHub)"),
        ("app-token", "it is not a user's token"),
        (
            "busy",
            "GitHub answered 503 Service Unavailable; try again later",
        ),
    ] {
        let error = github::login("gh", &gh, token).await.unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "{token}: {error:#}"
        );
    }
    let error = github::login("gh", &gh, "  ").await.unwrap_err();
    assert!(error.to_string().contains("no token given"), "{error}");
}

#[tokio::test]
async fn a_revoked_token_fails_the_check_with_a_login_hint() {
    let (_scratch, server) = setup().await;
    // Accepted at sign-in, revoked afterwards: the first answer is used once.
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "login": "octocat" })),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    status(&server, "tok-4", 401).await;
    let config = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let gh = github(&config, "gh");
    github::login("gh", &gh, "tok-4").await.unwrap();

    let error = github::check("gh", &gh).await.unwrap_err();
    assert!(matches!(error, Error::NeedsLogin { .. }), "{error}");
    assert!(
        error
            .to_string()
            .contains("GitHub rejected the stored token"),
        "{error}"
    );
}

#[tokio::test]
async fn a_sync_records_the_account_and_its_organisations() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-5", "octocat", Some("repo, read:org")).await;
    let page = |n: usize, from: usize| -> Vec<serde_json::Value> {
        (from..from + n)
            .map(|i| serde_json::json!({ "login": format!("org-{i}") }))
            .collect()
    };
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .and(query_param("page", "1"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(100, 0)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user/orgs"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(2, 100)))
        .mount(&server)
        .await;
    let config = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let gh = github(&config, "gh");

    // Before a sign-in: the profile, without organisations.
    let before = github::discover("gh", &gh).await.unwrap();
    assert!(matches!(&before[0].target, Target::GitHub { orgs, .. } if orgs.is_empty()));

    github::login("gh", &gh, "tok-5").await.unwrap();
    let profiles = github::discover("gh", &gh).await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, "gh/octocat/github");
    let Target::GitHub { login, orgs } = &profiles[0].target else {
        panic!("{:?}", profiles[0].target);
    };
    assert_eq!(login, "octocat");
    assert_eq!(orgs.len(), 102);
    assert_eq!(orgs[101], "org-101");
}

#[tokio::test]
async fn the_profile_exists_before_the_sign_in() {
    let (_scratch, _server) = setup().await;
    let config = config("[integrations.work]\ntype = \"github\"\nusername = \"Mona-Lisa\"\n");
    let profiles = github::discover("work", &github(&config, "work"))
        .await
        .unwrap();
    assert_eq!(profiles[0].id, "work/mona-lisa/github");
    assert!(matches!(&profiles[0].target, Target::GitHub { orgs, .. } if orgs.is_empty()));
}

#[tokio::test]
async fn git_gets_the_account_it_names() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-me", "octocat", None).await;
    user(&server, "tok-client", "jdoe-client", None).await;
    let config = config(
        "[integrations.me]\ntype = \"github\"\nusername = \"octocat\"\n\
         [integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\n\
         [integrations.later]\ntype = \"github\"\nusername = \"monalisa\"\n",
    );

    // Nothing signed in: other helpers answer.
    assert_eq!(
        github::choose_for_git(&config, None).unwrap(),
        GitChoice::NotOurs
    );

    github::login("me", &github(&config, "me"), "tok-me")
        .await
        .unwrap();
    // One account signed in answers without a username.
    assert_eq!(
        github::choose_for_git(&config, None).unwrap(),
        GitChoice::Use {
            integration: "me".into(),
            login: "octocat".into()
        }
    );

    github::login("client", &github(&config, "client"), "tok-client")
        .await
        .unwrap();
    assert_eq!(
        github::choose_for_git(&config, Some("JDoe-Client")).unwrap(),
        GitChoice::Use {
            integration: "client".into(),
            login: "jdoe-client".into()
        }
    );
    // Two signed in and no username: refused, naming the setting.
    let GitChoice::Refuse(why) = github::choose_for_git(&config, None).unwrap() else {
        panic!("several accounts need a username");
    };
    assert!(
        why.contains("credential.https://github.com.username"),
        "{why}"
    );
    // A configured account that is signed out is refused, not passed on.
    let GitChoice::Refuse(why) = github::choose_for_git(&config, Some("monalisa")).unwrap() else {
        panic!("a signed-out account is refused");
    };
    assert!(why.contains("run `fob login later`"), "{why}");
    // An account omnifob does not hold is left to other helpers.
    assert_eq!(
        github::choose_for_git(&config, Some("stranger")).unwrap(),
        GitChoice::NotOurs
    );
    assert_eq!(
        github::git_token("client", &github(&config, "client"))
            .await
            .unwrap(),
        "tok-client"
    );
}

/// github.com's device flow, answering `device/code` with a one-second
/// interval and the token request first with "pending", then `token`.
async fn device_flow(server: &MockServer, token: &str) {
    device_flow_asking(server, token, "repo+read%3Aorg+gist+workflow").await;
}

/// [`device_flow`] for a sign-in that asks for `scope`, form-encoded.
async fn device_flow_asking(server: &MockServer, token: &str, scope: &str) {
    use wiremock::matchers::body_string_contains;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .and(wiremock::matchers::body_string(format!(
            "client_id=app-1&scope={scope}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-1",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "error": "authorization_pending" })),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": token,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount(server)
        .await;
}

async fn setup_web() -> (Scratch, MockServer) {
    let server = MockServer::start().await;
    let endpoints = Endpoints {
        github_api: Some(server.uri()),
        github_web: Some(server.uri()),
        ..Default::default()
    };
    (
        Scratch::new("omnifob-github-device-test", endpoints),
        server,
    )
}

#[tokio::test]
async fn the_device_flow_signs_in_through_the_oauth_app() {
    let (_scratch, server) = setup_web().await;
    device_flow(&server, "gho-1").await;
    user(
        &server,
        "gho-1",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    let config = config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"app-1\"\n",
    );
    let gh = github(&config, "gh");
    assert_eq!(github::client_id(&gh), Some("app-1"));

    let mut shown = None;
    let account = github::device_login("gh", &gh, |start| {
        shown = Some((start.url.clone(), start.user_code.clone()));
    })
    .await
    .unwrap();
    assert_eq!(
        shown,
        Some(("https://github.com/login/device".into(), "ABCD-1234".into()))
    );
    assert_eq!(account.login, "octocat");
    assert_eq!(
        github::credentials("gh", &gh).await.unwrap().env["GH_TOKEN"],
        "gho-1"
    );
}

#[tokio::test]
async fn the_device_flow_goes_through_github_clis_app_by_default() {
    use wiremock::matchers::body_string_contains;
    let (_scratch, server) = setup_web().await;
    for (extra, client_id) in [
        ("", github::GITHUB_CLI_CLIENT_ID),
        (
            "oauth_app = \"git-credential-manager\"\n",
            github::GIT_CREDENTIAL_MANAGER_CLIENT_ID,
        ),
    ] {
        Mock::given(method("POST"))
            .and(path("/login/device/code"))
            .and(body_string_contains(format!("client_id={client_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "dev-default",
                "user_code": "WXYZ-0000",
                "verification_uri": "https://github.com/login/device",
                "expires_in": 900,
                "interval": 5
            })))
            .expect(1)
            .mount(&server)
            .await;
        let config = config(&format!(
            "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n{extra}"
        ));
        let gh = github(&config, "gh");
        assert_eq!(github::client_id(&gh), Some(client_id));
        let start = github::start_device_login("gh", &gh).await.unwrap();
        assert_eq!(start.user_code, "WXYZ-0000", "{extra}");
    }
}

#[tokio::test]
async fn the_device_flow_runs_in_two_steps() {
    let (_scratch, server) = setup_web().await;
    device_flow(&server, "gho-2").await;
    user(&server, "gho-2", "octocat", None).await;
    let config = config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"app-1\"\n",
    );
    let gh = github(&config, "gh");

    let error = github::finish_device_login("gh", &gh).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("run `fob login gh --start` first"),
        "{error}"
    );

    let start = github::start_device_login("gh", &gh).await.unwrap();
    assert_eq!(start.user_code, "ABCD-1234");
    assert!(
        omnifob_core::providers::has_started_sign_in("gh", config.integration("gh").unwrap())
            .unwrap()
    );
    // Another OAuth app in the config meanwhile: start again.
    let other = config_with_app("app-2");
    let error = github::finish_device_login("gh", &other).await.unwrap_err();
    assert!(
        error.to_string().contains("through another OAuth app"),
        "{error}"
    );
    assert!(
        !omnifob_core::providers::has_started_sign_in("gh", config.integration("gh").unwrap())
            .unwrap()
    );

    github::start_device_login("gh", &gh).await.unwrap();
    let account = github::finish_device_login("gh", &gh).await.unwrap();
    assert_eq!(account.login, "octocat");
    assert!(
        !omnifob_core::providers::has_started_sign_in("gh", config.integration("gh").unwrap())
            .unwrap()
    );
    assert!(github::is_signed_in("gh").unwrap());
}

/// `extra_scopes` joins the scopes the device flow asks for, and a stored
/// sign-in without one of them is not kept, so `fob login` signs in again;
/// a scope another granted scope includes counts as granted.
#[tokio::test]
async fn extra_scopes_are_asked_for_and_a_sign_in_without_them_is_not_kept() {
    let (_scratch, server) = setup_web().await;
    let app = "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"app-1\"\n";
    device_flow(&server, "gho-1").await;
    user(
        &server,
        "gho-1",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    let plain = github(&config(app), "gh");
    github::device_login("gh", &plain, |_| {}).await.unwrap();
    assert!(github::session_matches("gh", &plain).unwrap());

    let with_user = github(&config(&format!("{app}extra_scopes = [\"user\"]\n")), "gh");
    assert!(!github::session_matches("gh", &with_user).unwrap());

    server.reset().await;
    device_flow_asking(&server, "gho-2", "repo+read%3Aorg+gist+workflow+user").await;
    user(
        &server,
        "gho-2",
        "octocat",
        Some("gist, read:org, repo, user, workflow"),
    )
    .await;
    let account = github::device_login("gh", &with_user, |_| {})
        .await
        .unwrap();
    assert_eq!(
        account.scopes.as_deref(),
        Some(&["gist", "read:org", "repo", "user", "workflow"].map(String::from)[..])
    );
    assert!(github::session_matches("gh", &with_user).unwrap());
    let implied = github(
        &config(&format!(
            "{app}extra_scopes = [\"user:email\", \"public_repo\"]\n"
        )),
        "gh",
    );
    assert!(github::session_matches("gh", &implied).unwrap());
    let project = github(
        &config(&format!("{app}extra_scopes = [\"project\"]\n")),
        "gh",
    );
    assert!(!github::session_matches("gh", &project).unwrap());
}

fn config_with_app(id: &str) -> GitHubConfig {
    let config = config(&format!(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\nclient_id = \"{id}\"\n"
    ));
    github(&config, "gh")
}

#[tokio::test]
async fn a_device_flow_github_refuses_says_why() {
    let (_scratch, server) = setup_web().await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .and(wiremock::matchers::body_string_contains(
            "client_id=unknown",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .and(wiremock::matchers::body_string_contains(
            "client_id=no-device",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "error": "device_flow_disabled",
            "error_description": "Device Flow must be explicitly enabled for this App"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .and(wiremock::matchers::body_string_contains("client_id=denied"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-x", "user_code": "X", "verification_uri": "https://github.com/login/device",
            "expires_in": 900, "interval": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "error": "access_denied" })),
        )
        .mount(&server)
        .await;

    for (id, expected) in [
        (
            "unknown",
            "GitHub knows no OAuth app with client ID unknown",
        ),
        (
            "no-device",
            "Device Flow must be explicitly enabled for this App (device_flow_disabled)",
        ),
        ("denied", "the sign-in was cancelled on GitHub"),
    ] {
        let error = github::device_login("gh", &config_with_app(id), |_| {})
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{id}: {error:#}");
    }
    let unregistered = config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\n",
    );
    let error = github::start_device_login("gh", &github(&unregistered, "gh"))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("has no client_id yet"),
        "{error}"
    );
}

#[tokio::test]
async fn an_expiring_token_shows_when_it_ends() {
    let (_scratch, server) = setup().await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "GitHub-Authentication-Token-Expiration",
                    "2099-01-31 08:00:00 UTC",
                )
                .set_body_json(serde_json::json!({ "login": "jdoe-client" })),
        )
        .mount(&server)
        .await;
    let config = config(
        "[integrations.client]\ntype = \"github\"\nusername = \"jdoe-client\"\nsign_in = \"token\"\ntoken = \"fine-grained\"\nowner = \"acme\"\n",
    );
    let gh = github(&config, "client");
    let account = github::login("client", &gh, "github_pat_1").await.unwrap();
    assert_eq!(
        account.describe(),
        "jdoe-client (fine-grained token), until 2099-01-31 08:00 UTC"
    );
    let ends: jiff::Timestamp = "2099-01-31T08:00:00Z".parse().unwrap();
    assert_eq!(github::sign_in_ends("client").unwrap(), Some((ends, false)));
    let Integration::GitHub(_) = config.integration("client").unwrap() else {
        unreachable!()
    };
    assert!(matches!(
        omnifob_core::providers::sign_in("client", config.integration("client").unwrap()).unwrap(),
        omnifob_core::providers::SignIn::Session { expires_at, refreshable: false } if expires_at == ends
    ));
}

#[tokio::test]
async fn expired_pat_is_refused_and_session_matches_checks_sign_in_and_client() {
    let (_scratch, server) = setup().await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "GitHub-Authentication-Token-Expiration",
                    "2020-01-01 00:00:00 UTC",
                )
                .set_body_json(serde_json::json!({ "login": "octocat" })),
        )
        .mount(&server)
        .await;
    let cfg = config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
    );
    let gh = github(&cfg, "gh");
    github::login("gh", &gh, "github_pat_expired")
        .await
        .unwrap();
    assert!(!github::is_signed_in("gh").unwrap());
    let err = github::credentials("gh", &gh).await.unwrap_err();
    assert!(matches!(err, Error::NeedsLogin { .. }), "{err}");
    assert!(!github::session_matches("gh", &gh).unwrap());
}

/// An OAuth app with "Expire user access tokens" gives the device flow an
/// eight-hour token and a refresh token; once due, the token renews with
/// the client ID alone, never a client secret, and the rotated refresh
/// token replaces the spent one. A refused refresh asks for a new sign-in.
#[tokio::test]
async fn an_expiring_oauth_app_token_renews_without_a_client_secret() {
    use wiremock::matchers::body_string_contains;
    let (_scratch, server) = setup_web().await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-1",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount(&server)
        .await;
    // A minute left: due for renewal at once.
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ghu_first",
            "expires_in": 60,
            "refresh_token": "ghr_first",
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
            "scope": ""
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=ghr_first"))
        .and(body_string_contains("client_id=app-1"))
        .respond_with(|r: &wiremock::Request| {
            let body = String::from_utf8_lossy(&r.body);
            assert!(!body.contains("client_secret"), "{body}");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "ghu_second",
                "expires_in": 28800,
                "refresh_token": "ghr_second",
                "refresh_token_expires_in": 15897600,
                "token_type": "bearer"
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
    user(&server, "ghu_first", "octocat", Some("")).await;
    let gh = config_with_app("app-1");
    github::device_login("gh", &gh, |_| {}).await.unwrap();
    let (ends, renews) = github::sign_in_ends("gh").unwrap().unwrap();
    assert!(renews, "a refresh token renews the sign-in");
    assert!(ends > jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24 * 150));

    assert_eq!(
        github::credentials("gh", &gh).await.unwrap().env["GH_TOKEN"],
        "ghu_second"
    );
    // Not due any more, so no second renewal.
    assert_eq!(
        github::credentials("gh", &gh).await.unwrap().env["GH_TOKEN"],
        "ghu_second"
    );
}

/// `expiring_tokens` adds `offline_access` to the device flow's scopes, and
/// only then: the token GitHub issues for it expires and renews.
#[tokio::test]
async fn expiring_tokens_ask_for_offline_access() {
    let (_scratch, server) = setup_web().await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-1",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ghu_first",
            "expires_in": 28800,
            "refresh_token": "ghr_first",
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount(&server)
        .await;
    user(
        &server,
        "ghu_first",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    for expiring in [true, false] {
        let config = config(&format!(
            "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nexpiring_tokens = {expiring}\n"
        ));
        github::device_login("gh", &github(&config, "gh"), |_| {})
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let start = requests
            .iter()
            .rfind(|r| r.url.path() == "/login/device/code")
            .unwrap();
        let body = String::from_utf8_lossy(&start.body);
        assert_eq!(body.contains("offline_access"), expiring, "{body}");
    }
}

/// A refresh token GitHub refuses ends the OAuth app sign-in.
#[tokio::test]
async fn a_refused_oauth_app_refresh_asks_for_a_new_sign_in() {
    use wiremock::matchers::body_string_contains;
    let (_scratch, server) = setup_web().await;
    Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-1",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ghu_first",
            "expires_in": 60,
            "refresh_token": "ghr_first",
            "refresh_token_expires_in": 15897600
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "error": "bad_refresh_token",
            "error_description": "The refresh token passed is incorrect or expired."
        })))
        .mount(&server)
        .await;
    user(&server, "ghu_first", "octocat", Some("")).await;
    let gh = config_with_app("app-1");
    github::device_login("gh", &gh, |_| {}).await.unwrap();
    let error = github::credentials("gh", &gh).await.unwrap_err();
    assert!(matches!(error, Error::NeedsLogin { .. }), "{error}");
    assert!(error.to_string().contains("bad_refresh_token"), "{error}");
    assert!(!github::is_signed_in("gh").unwrap());
}

/// While another command renews, the token is used as long as it is valid.
#[tokio::test]
async fn a_renewal_needs_the_sign_in_to_itself() {
    let (guard, server) = setup_web().await;
    let gh = config_with_app("app-1");
    let expires_in = |seconds: i64| {
        let at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(seconds);
        store::set(
            "github/held/token",
            &serde_json::json!({
                "token": "ghu_first",
                "login": "octocat",
                "expires_at": at,
                "refresh_token": "ghr_first",
                "sign_in": "oauth",
                "client_id": "app-1",
            }),
        )
        .unwrap();
    };
    expires_in(-10);
    let call = github::credentials("held", &gh);
    guard.refused_while_held("held", &server, call).await;

    expires_in(60);
    let _held = store::try_lock("sign-in-held", std::time::Duration::ZERO)
        .await
        .unwrap();
    assert!(_held.is_some());
    let _short = guard.waiting(std::time::Duration::from_millis(100));
    let creds = github::credentials("held", &gh).await.unwrap();
    assert_eq!(creds.env["GH_TOKEN"], "ghu_first");
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// Turning on `expiring_tokens` keeps credential reads working with the old
/// non-expiring token, declines to reuse it on the next sign-in, keeps an
/// expiring renewable session without checking for `offline_access` in the
/// returned scope list, and leaves pasted tokens and the default setting alone.
#[tokio::test]
async fn expiring_tokens_reuse_and_missing_metadata_checks() {
    use wiremock::matchers::body_string_contains;

    let (_scratch, server) = setup_web().await;
    let plain_cfg = config("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n");
    let plain = github(&plain_cfg, "gh");
    let expiring_cfg = config(
        "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\nexpiring_tokens = true\n",
    );
    let expiring = github(&expiring_cfg, "gh");
    let token_cfg = config(
        "[integrations.pat]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
    );
    let pat = github(&token_cfg, "pat");

    // Non-expiring OAuth token stored first.
    let start_plain = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-plain",
            "user_code": "AAAA-1111",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let poll_plain = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-plain"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "gho_plain",
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    user(
        &server,
        "gho_plain",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    github::device_login("gh", &plain, |_| {}).await.unwrap();
    drop((start_plain, poll_plain));

    // Default setting matches; opting into expiring_tokens keeps reads working
    // but declines session reuse at the next explicit sign-in.
    assert!(github::session_matches("gh", &plain).unwrap());
    assert!(!github::session_matches("gh", &expiring).unwrap());
    assert_eq!(
        github::credentials("gh", &expiring).await.unwrap().env["GH_TOKEN"],
        "gho_plain"
    );

    // Pasted tokens are unaffected by the OAuth expiring_tokens rule.
    user(
        &server,
        "ghp_pat",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    github::login("pat", &pat, "ghp_pat").await.unwrap();
    assert!(github::session_matches("pat", &pat).unwrap());

    // A reply missing expiry, refresh metadata, or both under expiring_tokens
    // is refused and leaves the older working session untouched.
    for (case, reply, expected_missing) in [
        (
            "dev-no-both",
            serde_json::json!({
                "access_token": "gho_missing_both",
                "token_type": "bearer",
                "scope": "gist,read:org,repo,workflow"
            }),
            "without an expiry or a refresh token",
        ),
        (
            "dev-no-refresh",
            serde_json::json!({
                "access_token": "ghu_missing_refresh",
                "expires_in": 28800,
                "token_type": "bearer",
                "scope": "gist,read:org,repo,workflow"
            }),
            "without a refresh token",
        ),
        (
            "dev-no-expiry",
            serde_json::json!({
                "access_token": "ghu_missing_expiry",
                "refresh_token": "ghr_no_expiry",
                "token_type": "bearer",
                "scope": "gist,read:org,repo,workflow"
            }),
            "without an expiry",
        ),
    ] {
        let token = reply["access_token"].as_str().unwrap().to_string();
        let start = Mock::given(method("POST"))
            .and(path("/login/device/code"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": case,
                "user_code": "BBBB-2222",
                "verification_uri": "https://github.com/login/device",
                "expires_in": 900,
                "interval": 1
            })))
            .mount_as_scoped(&server)
            .await;
        let poll = Mock::given(method("POST"))
            .and(path("/login/oauth/access_token"))
            .and(body_string_contains(format!("device_code={case}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
            .mount_as_scoped(&server)
            .await;
        user(
            &server,
            &token,
            "octocat",
            Some("gist, read:org, repo, workflow"),
        )
        .await;
        let err = github::device_login("gh", &expiring, |_| {})
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains(expected_missing), "{case}: {text}");
        assert!(text.contains("expiring_tokens = true"), "{case}: {text}");
        // Older working token is preserved.
        assert_eq!(
            github::credentials("gh", &expiring).await.unwrap().env["GH_TOKEN"],
            "gho_plain"
        );
        drop((start, poll));
    }

    // Changing expiring_tokens between --start and --wait refuses the stale attempt.
    let start_stale = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-stale",
            "user_code": "CCCC-3333",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    github::start_device_login("gh", &plain).await.unwrap();
    drop(start_stale);
    let err = github::finish_device_login("gh", &expiring)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("token-expiry setting"), "{err:#}");
    assert_eq!(
        github::credentials("gh", &expiring).await.unwrap().env["GH_TOKEN"],
        "gho_plain"
    );

    // An expiring, renewable session without `offline_access` in the returned
    // scope list matches both expiring_tokens = true and default config.
    let start_exp = Mock::given(method("POST"))
        .and(path("/login/device/code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-exp",
            "user_code": "DDDD-4444",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 1
        })))
        .mount_as_scoped(&server)
        .await;
    let poll_exp = Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .and(body_string_contains("device_code=dev-exp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ghu_exp",
            "expires_in": 28800,
            "refresh_token": "ghr_exp",
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
            "scope": "gist,read:org,repo,workflow"
        })))
        .mount_as_scoped(&server)
        .await;
    user(
        &server,
        "ghu_exp",
        "octocat",
        Some("gist, read:org, repo, workflow"),
    )
    .await;
    github::device_login("gh", &expiring, |_| {}).await.unwrap();
    drop((start_exp, poll_exp));

    assert!(github::session_matches("gh", &expiring).unwrap());
    assert!(github::session_matches("gh", &plain).unwrap());
    let (ends, renews) = github::sign_in_ends("gh").unwrap().unwrap();
    assert!(renews);
    assert!(ends > jiff::Timestamp::now());
}

#[tokio::test]
async fn signing_keys_use_public_pages_and_compare_key_material() {
    let (_scratch, server) = setup().await;
    for (page, keys) in [
        (
            "1",
            vec![serde_json::json!({"key":"ssh-ed25519 YWJj", "title":"xyz"}); 100],
        ),
        (
            "2",
            vec![serde_json::json!({"key":"ssh-ed25519 eHl6 unrelated-comment"})],
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/users/octocat/ssh_signing_keys"))
            .and(query_param("page", page))
            .and(query_param("per_page", "100"))
            .and(|req: &wiremock::Request| !req.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(keys))
            .mount(&server)
            .await;
    }
    assert!(
        github::signing_key_registered("octocat", b"xyz")
            .await
            .unwrap()
    );
    assert!(
        !github::signing_key_registered("octocat", b"other")
            .await
            .unwrap()
    );
    assert!(
        github::signing_key_registered("other", b"xyz")
            .await
            .is_err()
    );
}
