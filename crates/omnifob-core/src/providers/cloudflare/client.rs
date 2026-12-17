//! The Cloudflare API client: requests, pages, errors, and renewing an
//! OAuth sign-in when the API refuses its token.

use anyhow::{Context, bail};
use jiff::Timestamp;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Owner;
use crate::Result;
use crate::config::{CloudflareConfig, CloudflareTokenType};
use crate::http::Retry;

pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// The API base URL; the context's `cloudflare_api` endpoint
/// (`OMNIFOB_CLOUDFLARE_API`) overrides it for testing.
pub(super) fn api_base() -> String {
    crate::Context::current()
        .endpoints()
        .cloudflare_api
        .clone()
        .unwrap_or_else(|| API_BASE.to_string())
}

/// A thin client for the Cloudflare v4 API.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    pub(super) base: String,
    /// Shared by clones, so a renewed access token serves them all.
    token: std::sync::Arc<std::sync::Mutex<String>>,
    /// The browser sign-in the token belongs to: renewed, and the request
    /// sent once more, when Cloudflare rejects it with 401.
    oauth: Option<std::sync::Arc<(String, CloudflareConfig)>>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ApiMessage {
    pub(super) code: i64,
    message: String,
}

#[derive(Deserialize)]
pub(super) struct ResultInfo {
    #[serde(default)]
    total_pages: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PermissionGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct Account {
    pub(super) id: String,
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct Token {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) expires_on: Option<Timestamp>,
    #[serde(default)]
    pub(super) policies: Vec<Value>,
    #[serde(default)]
    pub(super) condition: Option<Value>,
}

/// The API's answer to a new token. Not `Debug`: it holds the token's value.
#[derive(Deserialize)]
pub(super) struct CreatedToken {
    #[serde(default)]
    pub(super) id: Value,
    #[serde(default)]
    pub(super) value: Value,
}

/// A request the API answered with an error.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(super) struct Refused {
    message: String,
    status: reqwest::StatusCode,
    codes: Vec<i64>,
}

impl Refused {
    /// Whether this is how the API answers for an account-owned token that
    /// does not exist: 404 with error 1003 alone, for GET and DELETE alike
    /// (checked live 2026-12-17). Any other 404, such as 7003 for an account
    /// it does not route to, says nothing about the token.
    pub(super) fn no_such_token(&self) -> bool {
        self.status == reqwest::StatusCode::NOT_FOUND && self.codes == [1003]
    }

    /// Whether the API may have done what it was asked before it failed.
    pub(super) fn uncertain(&self) -> bool {
        self.status.is_server_error()
    }

    /// Whether the API answered 404 for anything but a path it does not know.
    pub(super) fn not_found(&self) -> bool {
        self.status == reqwest::StatusCode::NOT_FOUND && !self.codes.contains(&7003)
    }
}

impl Client {
    /// The same API endpoint, authenticated with another token.
    pub fn with_token(&self, token: impl Into<String>) -> Self {
        Self {
            http: self.http.clone(),
            base: self.base.clone(),
            token: std::sync::Arc::new(std::sync::Mutex::new(token.into())),
            oauth: None,
        }
    }

    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            http: crate::http::client(),
            base: base.into(),
            token: std::sync::Arc::new(std::sync::Mutex::new(token.into())),
            oauth: None,
        }
    }

    /// A client with the access token of `integration`'s browser sign-in,
    /// renewed once if Cloudflare rejects it.
    pub(super) async fn for_sign_in(
        base: String,
        integration: &str,
        config: &CloudflareConfig,
    ) -> Result<Self> {
        let token = super::oauth::access_token(integration, config).await?;
        Ok(Self {
            oauth: Some(std::sync::Arc::new((
                integration.to_string(),
                config.clone(),
            ))),
            ..Self::new(base, token)
        })
    }

    pub(super) fn token(&self) -> String {
        self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(super) async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> anyhow::Result<(T, Option<ResultInfo>)> {
        let mut renewed = false;
        let (status, text) = loop {
            let token = self.token();
            let url = format!("{}{path}", self.base);
            let retry = match method {
                Method::POST => Retry::Once,
                _ => Retry::Repeatable,
            };
            let response = crate::http::send_with_retry(retry, || {
                let mut request = self
                    .http
                    .request(method.clone(), &url)
                    .bearer_auth(&token)
                    .query(query);
                if let Some(body) = body {
                    request = request.json(body);
                }
                request
            })
            .await
            .with_context(|| format!("{method} {path}"))?;
            let status = response.status();
            let text = response.text().await?;
            if !renewed
                && let Some(oauth) = &self.oauth
                && rejects_token(status, &text)
            {
                // An access token can stop working before its time (rotated
                // by another renewal, or revoked); one renewal is worth a try.
                tracing::debug!(
                    "{method} {path}: Cloudflare rejected the access token; renewing it"
                );
                let (integration, config) = &**oauth;
                let fresh = super::oauth::renew_rejected(integration, config, &token).await?;
                *self.token.lock().unwrap_or_else(|e| e.into_inner()) = fresh;
                renewed = true;
                continue;
            }
            break (status, text);
        };
        let envelope: Envelope<T> = crate::redact::from_json(&text).with_context(|| {
            format!(
                "{method} {path}: unexpected response ({status}), {}",
                crate::redact::describe_body(&text)
            )
        })?;
        if !envelope.success {
            let messages: Vec<_> = envelope
                .errors
                .iter()
                .map(|e| format!("{} (code {})", e.message, e.code))
                .collect();
            return Err(Refused {
                message: format!("{method} {path} failed ({status}): {}", messages.join("; ")),
                status,
                codes: envelope.errors.iter().map(|e| e.code).collect(),
            }
            .into());
        }
        let result = envelope
            .result
            .with_context(|| format!("{method} {path}: empty result"))?;
        Ok((result, envelope.result_info))
    }

    pub(super) async fn get<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        Ok(self.call(Method::GET, path, &[], None).await?.0)
    }

    pub(super) async fn get_all<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<Vec<T>> {
        let mut all = Vec::new();
        let mut page = 1;
        loop {
            let query = [("page", page.to_string()), ("per_page", "50".to_string())];
            let (items, info): (Vec<T>, _) = self.call(Method::GET, path, &query, None).await?;
            // The page asked for, not the one echoed back, so an answer
            // that echoes a wrong page cannot repeat or skip pages.
            let done = items.is_empty()
                || info
                    .and_then(|i| i.total_pages)
                    .is_none_or(|total| page >= total);
            all.extend(items);
            if done {
                return Ok(all);
            }
            page += 1;
        }
    }

    /// Path prefix for the token endpoints of either ownership model.
    /// Checks that the bootstrap token is active; returns its id.
    pub async fn verify(
        &self,
        token_type: CloudflareTokenType,
        account_id: &str,
    ) -> anyhow::Result<String> {
        #[derive(Deserialize)]
        struct Verified {
            id: String,
            status: String,
        }
        let path = format!(
            "{}/verify",
            Owner::new(token_type, account_id).tokens_path()
        );
        let verified: Verified = self.get(&path).await?;
        if verified.status != "active" {
            bail!("the token is {}, not active", verified.status);
        }
        Ok(verified.id)
    }

    pub async fn permission_groups(
        &self,
        token_type: CloudflareTokenType,
        account_id: &str,
    ) -> anyhow::Result<Vec<PermissionGroup>> {
        let path = format!(
            "{}/permission_groups",
            Owner::new(token_type, account_id).tokens_path()
        );
        self.get_all(&path).await
    }
}

/// Whether an answer says the token itself is not accepted: 401, or 403
/// with error 10000 ("Authentication error"), which Cloudflare answers for
/// an access token that was revoked or replaced. Other 403s (a missing
/// permission) are not about the token.
fn rejects_token(status: reqwest::StatusCode, body: &str) -> bool {
    #[derive(Deserialize)]
    struct Errors {
        #[serde(default)]
        errors: Vec<ApiMessage>,
    }
    status == reqwest::StatusCode::UNAUTHORIZED
        || status == reqwest::StatusCode::FORBIDDEN
            && serde_json::from_str::<Errors>(body)
                .is_ok_and(|b| b.errors.iter().any(|e| e.code == 10000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_authentication_errors_reject_the_token() {
        use reqwest::StatusCode;
        let error = |code: i64| {
            json!({ "success": false, "errors": [{ "code": code, "message": "m" }] }).to_string()
        };
        assert!(rejects_token(StatusCode::UNAUTHORIZED, ""));
        assert!(rejects_token(StatusCode::FORBIDDEN, &error(10000)));
        assert!(!rejects_token(StatusCode::FORBIDDEN, &error(9109)));
        assert!(!rejects_token(StatusCode::FORBIDDEN, "<html>"));
        assert!(!rejects_token(StatusCode::BAD_REQUEST, &error(10000)));
    }
}
