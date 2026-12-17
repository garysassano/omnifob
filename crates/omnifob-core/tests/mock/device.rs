//! Device sign-ins in two steps, which end the same way at every provider
//! whatever happens between the start and the approval.

use std::time::{Duration, Instant};

use crate::support::Scratch;
use omnifob_core::config::{Config, Integration};
use omnifob_core::providers::{self, SignIn, aws, azure, github};
use omnifob_core::{Context, Endpoints};
use serde_json::json;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONFIG: &str = r#"
[integrations.aws]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.azure]
type = "azure"

[integrations.github]
type = "github"
username = "octocat"
"#;

/// Runs each scenario at every provider, as a test of its own so they can
/// wait in parallel.
macro_rules! at_every_provider {
    ($($scenario:ident),* $(,)?) => {$(
        mod $scenario {
            #[tokio::test]
            async fn aws() {
                super::$scenario("aws").await;
            }

            #[tokio::test]
            async fn azure() {
                super::$scenario("azure").await;
            }

            #[tokio::test]
            async fn github() {
                super::$scenario("github").await;
            }
        }
    )*};
}

at_every_provider!(
    a_newer_start_is_not_undone_by_the_one_before,
    the_same_approval_is_waited_for_after_an_interruption,
    one_of_two_waiters_signs_in,
    an_attempt_that_is_over_signs_nobody_in,
);

/// What a provider may answer a poll.
#[derive(Clone, Copy)]
enum Answer {
    Pending,
    SlowDown,
    Approved,
    /// The code is declined, or was used.
    Refused,
    Outage,
    /// A proxy's page, say.
    Garbage,
}

struct Provider {
    name: &'static str,
    integration: Integration,
    server: MockServer,
    _scratch: Scratch,
}

impl Provider {
    async fn new(name: &'static str) -> Self {
        let server = MockServer::start().await;
        let endpoints = Endpoints {
            aws: Some(server.uri()),
            azure: Some(server.uri()),
            github_api: Some(server.uri()),
            github_web: Some(server.uri()),
            ..Default::default()
        };
        let scratch = Scratch::with("omnifob-device", Context::builder().endpoints(endpoints));
        let post = |p: &str| Mock::given(method("POST")).and(path(p.to_string()));
        post("/client/register")
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "clientId": "client-1",
                "clientSecret": "secret-1",
                "clientIdIssuedAt": 1_700_000_000,
                "clientSecretExpiresAt": 4_102_444_800i64, // 2100
            })))
            .mount(&server)
            .await;
        // Slow, so another process can act while the token is checked.
        Mock::given(method("GET"))
            .and(path("/user"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(500))
                    .set_body_json(json!({ "login": "octocat", "id": 1 })),
            )
            .mount(&server)
            .await;
        let config = Config::parse(CONFIG).unwrap();
        Self {
            name,
            integration: config.integration(name).unwrap().clone(),
            server,
            _scratch: scratch,
        }
    }

    /// Starts a sign-in with the device code `code`, polled every second.
    async fn start(&self, code: &str, expires_in: u64) {
        let device = match self.name {
            "aws" => json!({
                "deviceCode": code,
                "userCode": "ABCD-EFGH",
                "verificationUri": "https://device.example/",
                "expiresIn": expires_in,
                "interval": 1,
            }),
            _ => json!({
                "device_code": code,
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://github.com/login/device",
                "expires_in": expires_in,
                "interval": 1,
            }),
        };
        let at = match self.name {
            "aws" => "/device_authorization",
            "azure" => "/organizations/oauth2/v2.0/devicecode",
            _ => "/login/device/code",
        };
        let _mock = Mock::given(method("POST"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(device))
            .mount_as_scoped(&self.server)
            .await;
        match &self.integration {
            Integration::AwsSso(c) => drop(aws::sso::start_device_login("aws", c).await.unwrap()),
            Integration::Azure(c) => drop(azure::start_device_login("azure", c).await.unwrap()),
            Integration::GitHub(c) => drop(github::start_device_login("github", c).await.unwrap()),
            _ => unreachable!(),
        }
    }

    async fn finish(&self) -> Result<(), String> {
        let finished = match &self.integration {
            Integration::AwsSso(c) => aws::sso::finish_device_login("aws", c).await,
            Integration::Azure(c) => azure::finish_device_login("azure", c).await.map(drop),
            Integration::GitHub(c) => github::finish_device_login("github", c).await.map(drop),
            _ => unreachable!(),
        };
        finished.map_err(|e| format!("{e:#}"))
    }

    /// Polls for `code` get `answers` in turn, the last one for good.
    async fn answer(&self, code: &str, answers: &[Answer]) {
        for (i, answer) in answers.iter().enumerate() {
            let at = match self.name {
                "aws" => "/token",
                "azure" => "/organizations/oauth2/v2.0/token",
                _ => "/login/oauth/access_token",
            };
            let mock = Mock::given(method("POST"))
                .and(path(at))
                .and(body_string_contains(code))
                .respond_with(self.response(*answer))
                .with_priority(i as u8 + 1);
            let times = match answer {
                // The AWS SDK asks three times itself.
                Answer::Outage if self.name == "aws" => 3,
                _ => 1,
            };
            match i + 1 == answers.len() {
                true => mock.mount(&self.server).await,
                false => mock.up_to_n_times(times).mount(&self.server).await,
            }
        }
    }

    fn response(&self, answer: Answer) -> ResponseTemplate {
        let error = |aws: &str, oauth: &str| match self.name {
            "aws" => ResponseTemplate::new(400)
                .insert_header("x-amzn-errortype", aws)
                .set_body_json(json!({ "message": aws })),
            "azure" => ResponseTemplate::new(400).set_body_json(json!({ "error": oauth })),
            _ => ResponseTemplate::new(200).set_body_json(json!({ "error": oauth })),
        };
        match answer {
            Answer::Pending => error("AuthorizationPendingException", "authorization_pending"),
            Answer::SlowDown => error("SlowDownException", "slow_down"),
            Answer::Refused => error("InvalidGrantException", "access_denied"),
            Answer::Outage => ResponseTemplate::new(503).set_body_string("busy"),
            Answer::Garbage => ResponseTemplate::new(200).set_body_string("<html>"),
            Answer::Approved => match self.name {
                "aws" => ResponseTemplate::new(200).set_body_json(json!({
                    "accessToken": "a1",
                    "tokenType": "Bearer",
                    "expiresIn": 3600,
                    "refreshToken": "r1",
                })),
                "azure" => crate::azure::tokens("a1", "r1"),
                _ => ResponseTemplate::new(200).set_body_json(json!({ "access_token": "gho_1" })),
            },
        }
    }

    fn is_waiting(&self) -> bool {
        providers::has_started_sign_in(self.name, &self.integration).unwrap()
    }

    fn is_signed_in(&self) -> bool {
        let state = providers::sign_in(self.name, &self.integration).unwrap();
        !matches!(state, SignIn::SignedOut(_))
    }
}

/// A `--wait` that ends after a newer `--start` leaves that one alone,
/// whether the person declined the old code or approved it.
async fn a_newer_start_is_not_undone_by_the_one_before(name: &'static str) {
    for end in [Answer::Refused, Answer::Approved] {
        let p = Provider::new(name).await;
        p.answer("dev-old", &[Answer::Pending, end]).await;
        p.answer("dev-new", &[Answer::Approved]).await;
        p.start("dev-old", 600).await;
        let (old, ()) = tokio::join!(p.finish(), async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            p.start("dev-new", 600).await;
        });
        let old = old.unwrap_err();
        assert!(old.contains("a newer sign-in was started"), "{name}: {old}");
        assert!(p.is_waiting(), "{name}");
        assert!(!p.is_signed_in(), "{name}");

        p.finish().await.unwrap();
        assert!(p.is_signed_in() && !p.is_waiting(), "{name}");
    }
}

/// An outage does not lose the approval: polling goes on, less often, and a
/// `--wait` that was stopped or gave up can be run again.
async fn the_same_approval_is_waited_for_after_an_interruption(name: &'static str) {
    let p = Provider::new(name).await;
    let answers = [Answer::Outage, Answer::SlowDown, Answer::Approved];
    p.answer("dev-1", &answers).await;
    p.start("dev-1", 600).await;
    // Stopped while waiting, as by Ctrl-C or an agent's time limit.
    let stopped = tokio::time::timeout(Duration::from_millis(300), p.finish()).await;
    assert!(stopped.is_err() && p.is_waiting(), "{name}");
    let started = Instant::now();
    p.finish().await.unwrap();
    // One second, then two after the outage, then six or more.
    assert!(started.elapsed() >= Duration::from_secs(9), "{name}");
    assert!(p.is_signed_in() && !p.is_waiting(), "{name}");

    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Garbage, Answer::Approved])
        .await;
    p.start("dev-1", 600).await;
    let error = p.finish().await.unwrap_err();
    let again = format!("`fob login {name} --wait` goes on with it");
    assert!(error.contains(&again), "{error}");
    assert!(p.is_waiting() && !p.is_signed_in(), "{name}");
    p.finish().await.unwrap();
    assert!(p.is_signed_in(), "{name}");
}

/// Two processes waiting for one code: it works once, and the one that got
/// the tokens stores them although the other was told the code is spent.
async fn one_of_two_waiters_signs_in(name: &'static str) {
    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Approved, Answer::Refused])
        .await;
    p.start("dev-1", 600).await;
    let (a, b) = tokio::join!(p.finish(), p.finish());
    assert!(a.is_ok() != b.is_ok(), "{name}: {a:?} {b:?}");
    assert!(p.is_signed_in() && !p.is_waiting(), "{name}");
}

/// A refusal, an expiry or a removal is final, and nothing is stored after.
async fn an_attempt_that_is_over_signs_nobody_in(name: &'static str) {
    let again = format!("run `fob login {name} --start` again");

    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Refused]).await;
    p.start("dev-1", 600).await;
    p.finish().await.unwrap_err();
    assert!(!p.is_waiting(), "{name}");
    let error = p.finish().await.unwrap_err();
    assert!(
        error.contains("has ended") && error.contains(&again),
        "{error}"
    );

    // The approval may have been in the answer that did not arrive.
    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Outage, Answer::Refused]).await;
    p.start("dev-1", 600).await;
    let error = p.finish().await.unwrap_err();
    assert!(
        error.contains("an earlier answer did not arrive"),
        "{error}"
    );

    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Pending]).await;
    p.start("dev-1", 2).await;
    let started = Instant::now();
    let error = p.finish().await.unwrap_err();
    assert!(error.contains("not approved in time"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(4), "{name}");
    assert!(!p.is_waiting(), "{name}");

    // Signed out while waiting.
    let p = Provider::new(name).await;
    p.answer("dev-1", &[Answer::Approved]).await;
    p.start("dev-1", 600).await;
    let (finished, ()) = tokio::join!(p.finish(), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        providers::logout(p.name, &p.integration).await.unwrap();
    });
    let error = finished.unwrap_err();
    assert!(error.contains("finished or removed by another"), "{error}");
    assert!(!p.is_signed_in() && !p.is_waiting(), "{name}");
}
