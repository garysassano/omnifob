//! Google Cloud sign-in and commands.

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{
    Fob, browser_is_here, browser_sign_in, exec_child, exec_endpoint_child, lines, unsigned_jwt,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_google_account_signs_in_in_the_browser_and_runs_commands() {
    if !browser_is_here() {
        return;
    }
    let server = MockServer::start().await;
    let id_token =
        unsigned_jwt(&json!({ "email": "me@example.com", "sub": "1", "exp": 4_102_444_800i64 }));
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "user-access-1",
            "expires_in": 3599,
            "refresh_token": "refresh-1",
            "id_token": id_token,
            "scope": "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform",
            "token_type": "Bearer",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{ "projectId": "proj-a" }],
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let fob = Fob::new("gcp").with_var("OMNIFOB_GOOGLE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.g]\ntype = \"gcp\"\n");

    let signed_in = browser_sign_in(&fob, &["login", "g", "--no-browser"], "&scope=x");
    assert!(signed_in.status.success(), "{}", signed_in.stderr);
    assert!(
        signed_in
            .stderr
            .contains("signed in to Google as me@example.com"),
        "{}",
        signed_in.stderr
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["g/proj-a/user"]);

    let printed = exec_child(
        &fob,
        "g/proj-a/user",
        &[],
        &[
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            "CLOUDSDK_CORE_PROJECT",
            "GOOGLE_CLOUD_PROJECT",
        ],
    );
    assert_eq!(
        printed,
        [
            "CLOUDSDK_AUTH_ACCESS_TOKEN=user-access-1",
            "CLOUDSDK_CORE_PROJECT=proj-a",
            "GOOGLE_CLOUD_PROJECT=proj-a"
        ]
    );
    let (stdout, _) = fob.ok(&["console", "g/proj-a/user", "--print"]);
    assert!(
        stdout.starts_with("https://console.cloud.google.com/") && stdout.contains("proj-a"),
        "{stdout}"
    );
    // Application Default Credentials that run fob, picked by project too.
    let audience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/google";
    let (stdout, _) = fob.ok(&[
        "export",
        "gcp-adc",
        "--account-id",
        "proj-a",
        "--audience",
        audience,
    ]);
    let adc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(adc["audience"], audience, "{adc}");
    assert_eq!(
        adc["credential_source"]["executable"]["command"],
        "fob creds g/proj-a/user --format gcp-executable",
        "{adc}"
    );
    assert!(
        fob.fails(&["export", "gcp-adc", "--audience", audience])
            .contains("required")
    );
    // The ADC endpoint the client libraries use, and gcloud's token file
    // in place of its variable.
    assert_eq!(
        exec_endpoint_child(&fob, "g/proj-a/user", &[]),
        [
            "google wrong secret HTTP/1.1 400 Bad Request",
            "google HTTP/1.1 200 OK user-access-1"
        ]
    );
    assert_eq!(
        exec_endpoint_child(&fob, "g/proj-a/user", &["--no-server", "--token-file"]),
        ["token file user-access-1 (variable unset)"]
    );
    // kubectl's exec credential for GKE, and the ID token Google's
    // executable-sourced credentials read.
    let (stdout, _) = fob.ok(&["creds", "g/proj-a/user", "--format", "k8s-exec"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["status"]["token"], "user-access-1", "{value}");
    let (stdout, _) = fob.ok(&["creds", "g/proj-a/user", "--format", "gcp-executable"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["success"], true, "{value}");
    assert_eq!(value["id_token"], id_token, "{value}");
    let stderr = fob.fails(&[
        "creds",
        "g/proj-a/user",
        "--format",
        "gcp-executable",
        "--ttl",
        "1h",
    ]);
    assert!(stderr.contains("--ttl does not apply"), "{stderr}");

    let (_, stderr) = fob.ok(&["logout", "g"]);
    assert!(stderr.contains("signed out of 'g'"), "{stderr}");
    assert!(!fob.secret("gcp/g/oauth").exists());
}
