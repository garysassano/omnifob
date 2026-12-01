//! GitHub integrations against a mock of the REST API: what a sign-in
//! stores, what a sync records, what a check reports, and which account
//! answers git. Tokens go to an in-memory store, never the keychain.

use crate::support::Scratch;
use omnifob_core::config::{Config, GitHubConfig, Integration};
use omnifob_core::providers::github::{self, GitChoice};
use omnifob_core::{Endpoints, Error, Target};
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
    let config = config("[integrations.gh]\ntype = \"github\"\n");
    let gh = github(&config, "gh");

    assert!(!github::is_signed_in("gh").unwrap());
    let account = github::login("gh", &gh, " tok-1\n").await.unwrap();
    assert_eq!(account.login, "Octocat");
    assert_eq!(
        account.describe(),
        "Octocat with scopes repo, read:org, gist, workflow"
    );
    assert!(github::is_signed_in("gh").unwrap());
    assert_eq!(
        github::login_of("gh", &gh).unwrap().as_deref(),
        Some("Octocat")
    );

    let creds = github::credentials("gh", &gh).unwrap();
    assert_eq!(creds.env["GH_TOKEN"], "tok-1");
    assert_eq!(creds.env["GITHUB_TOKEN"], "tok-1");
    assert_eq!(creds.expires_at, None);

    assert_eq!(
        github::check("gh", &gh).await.unwrap(),
        "signed in as Octocat with scopes repo, read:org, gist, workflow"
    );
    assert!(github::logout("gh").unwrap());
    assert!(matches!(
        github::credentials("gh", &gh),
        Err(Error::NeedsLogin { .. })
    ));
}

#[tokio::test]
async fn a_token_for_another_account_than_login_is_refused() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-2", "someone-else", None).await;
    let config = config("[integrations.gh]\ntype = \"github\"\nlogin = \"octocat\"\n");
    let gh = github(&config, "gh");

    let error = github::login("gh", &gh, "tok-2").await.unwrap_err();
    assert!(
        format!("{error:#}").contains(
            "the token belongs to someone-else, but 'gh' signs in as octocat; sign in as octocat, or change `login`"
        ),
        "{error:#}"
    );
    assert!(!github::is_signed_in("gh").unwrap());
}

#[tokio::test]
async fn a_changed_login_asks_for_a_new_sign_in() {
    let (_scratch, server) = setup().await;
    user(&server, "tok-3", "octocat", None).await;
    let before = config("[integrations.gh]\ntype = \"github\"\n");
    github::login("gh", &github(&before, "gh"), "tok-3")
        .await
        .unwrap();

    let after = config("[integrations.gh]\ntype = \"github\"\nlogin = \"monalisa\"\n");
    let error = github::credentials("gh", &github(&after, "gh")).unwrap_err();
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
    let config = config("[integrations.gh]\ntype = \"github\"\n");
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
    let config = config("[integrations.gh]\ntype = \"github\"\n");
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
    let config = config("[integrations.gh]\ntype = \"github\"\n");
    let gh = github(&config, "gh");

    // Before a sign-in the account is not known yet.
    assert!(github::discover("gh", &gh).await.unwrap().is_empty());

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
async fn a_configured_login_gives_a_profile_before_the_sign_in() {
    let (_scratch, _server) = setup().await;
    let config = config("[integrations.work]\ntype = \"github\"\nlogin = \"Mona-Lisa\"\n");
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
        "[integrations.me]\ntype = \"github\"\n\
         [integrations.client]\ntype = \"github\"\n\
         [integrations.later]\ntype = \"github\"\nlogin = \"monalisa\"\n",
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
        github::git_token("client", &github(&config, "client")).unwrap(),
        "tok-client"
    );
}
