//! Entra ID sign-in and commands.

use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{Fob, exec_child, exec_endpoint_child, lines, unsigned_jwt};

const TENANT: &str = "11111111-1111-1111-1111-111111111111";

/// Entra ID and Resource Manager: a device-flow sign-in that is approved
/// on the second poll, one tenant and one subscription.
async fn mount_azure(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/organizations/oauth2/v2.0/devicecode"))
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
        .and(body_string_contains("device_code=dev-1"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "authorization_pending",
        })))
        .up_to_n_times(1)
        .mount(server)
        .await;
    let id_token = unsigned_jwt(&json!({ "preferred_username": "me@contoso.com", "tid": TENANT }));
    Mock::given(method("POST"))
        .and(wiremock::matchers::path_regex("/oauth2/v2.0/token$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token_type": "Bearer",
            "access_token": "arm-1",
            "expires_in": 3599,
            "refresh_token": "refresh-1",
            "id_token": id_token,
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tenants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "tenantId": TENANT }],
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/subscriptions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{ "subscriptionId": "sub-a", "displayName": "Prod", "state": "Enabled" }],
        })))
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_entra_id_account_signs_in_with_a_code_and_runs_commands() {
    let server = MockServer::start().await;
    mount_azure(&server).await;
    let fob = Fob::new("azure").with_var("OMNIFOB_AZURE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.work]\ntype = \"azure\"\n");
    let stderr = fob.fails(&["login", "work", "--token-stdin"]);
    assert!(stderr.contains("it takes no token"), "{stderr}");

    let (_, stderr) = fob.ok(&["login", "work", "--device-code", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(
        stderr.contains("signed in to Entra ID as me@contoso.com"),
        "{stderr}"
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["work/prod/user"]);

    let printed = exec_child(
        &fob,
        "work/prod/user",
        &[],
        &[
            "AZURE_SUBSCRIPTION_ID",
            "AZURE_TENANT_ID",
            "ARM_SUBSCRIPTION_ID",
        ],
    );
    assert_eq!(
        printed,
        [
            "AZURE_SUBSCRIPTION_ID=sub-a",
            format!("AZURE_TENANT_ID={TENANT}").as_str(),
            "ARM_SUBSCRIPTION_ID=sub-a"
        ]
    );
    let (stdout, _) = fob.ok(&["console", "work/prod/user", "--print"]);
    assert!(stdout.contains("portal.azure.com"), "{stdout}");
    // The managed identity endpoint the Azure SDKs use, and none with
    // --no-server.
    assert_eq!(
        exec_endpoint_child(&fob, "work/prod/user", &[]),
        [
            "azure wrong secret HTTP/1.1 401 Unauthorized",
            "azure HTTP/1.1 200 OK arm-1"
        ]
    );
    assert!(exec_endpoint_child(&fob, "work/prod/user", &["--no-server"]).is_empty());
    // kubectl's exec credential for AKS: an Entra ID token.
    let (stdout, _) = fob.ok(&["creds", "work/prod/user", "--format", "k8s-exec"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["kind"], "ExecCredential", "{value}");
    assert_eq!(value["status"]["token"], "arm-1", "{value}");
    let stderr = fob.fails(&[
        "creds",
        "work/prod/user",
        "--format",
        "k8s-exec",
        "--no-cache",
    ]);
    assert!(stderr.contains("--no-cache does not apply"), "{stderr}");
    let (_, stderr) = fob.ok(&["check", "--integration", "work"]);
    assert!(!stderr.contains("FAIL"), "{stderr}");

    fob.ok(&["logout", "work"]);
    assert!(!fob.secret("azure/work/oauth").exists());
}

/// Entra ID's device sign-in in two steps; `--wait` polls past a pending
/// answer, as the one-step sign-in does.
#[tokio::test(flavor = "multi_thread")]
async fn an_entra_id_sign_in_starts_and_finishes_in_two_steps() {
    let server = MockServer::start().await;
    mount_azure(&server).await;
    let fob = Fob::new("azure-two-step").with_var("OMNIFOB_AZURE_ENDPOINT", &server.uri());
    fob.write_config("[integrations.work]\ntype = \"azure\"\n");
    let (_, stderr) = fob.ok(&["login", "work", "--start", "--no-browser"]);
    assert!(stderr.contains("code: ABCD-EFGH"), "{stderr}");
    assert!(
        stderr.contains("https://microsoft.com/devicelogin"),
        "{stderr}"
    );
    assert!(fob.secret("azure/work/pending").exists());
    let (_, stderr) = fob.ok(&["login", "work", "--wait"]);
    assert!(
        stderr.contains("signed in to Entra ID as me@contoso.com"),
        "{stderr}"
    );
    assert!(!fob.secret("azure/work/pending").exists());
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["work/prod/user"]);
}
