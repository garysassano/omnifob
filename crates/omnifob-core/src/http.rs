//! The HTTP client every provider uses for calls outside the AWS SDK.

use std::time::Duration;

use anyhow::Context;

/// How long to wait for a connection before giving up.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a whole request, response body included, may take.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// The user agent sent with every request. Cloudflare's bot protection
/// rejects requests without one (error 1010).
pub const USER_AGENT: &str = concat!("omnifob/", env!("CARGO_PKG_VERSION"));

/// A builder with the user agent and timeouts set, for a caller that needs
/// more settings or a shorter timeout.
///
/// Redirects are not followed: reqwest would send custom headers such as a
/// key in `X-Auth-Token` to the new host, and repeat a POST of secrets on a
/// 307 or 308, and no API omnifob calls answers with one, so a redirect
/// comes back as the response it is.
pub fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TIMEOUT)
}

/// The current [`Context`](crate::Context)'s client, with the user agent
/// and timeouts set, so no request can hang a command.
pub fn client() -> reqwest::Client {
    crate::Context::current().http()
}

const MAX_RETRIES: u32 = 3;
const BASE_RETRY_DELAY: Duration = Duration::from_millis(50);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);

/// Sends a request built by `make`, retrying up to [`MAX_RETRIES`] times on
/// HTTP 429 (Too Many Requests) and transient 5xx responses (502, 503, 504;
/// and 500 when `retry_500` is true). Honours a `Retry-After` header
/// (delta-seconds or HTTP-date, capped at 30 seconds), falling back to short
/// exponential backoff.
pub(crate) async fn send_with_retry(
    retry_500: bool,
    mut make: impl FnMut() -> reqwest::RequestBuilder,
) -> reqwest::Result<reqwest::Response> {
    let mut attempt = 0;
    loop {
        let response = make().send().await.map_err(without_query)?;
        let status = response.status();
        let transient = status == reqwest::StatusCode::TOO_MANY_REQUESTS
            || matches!(status.as_u16(), 502..=504)
            || (retry_500 && status == reqwest::StatusCode::INTERNAL_SERVER_ERROR);
        if !transient || attempt >= MAX_RETRIES {
            return Ok(response);
        }
        let delay = retry_after_delay(response.headers())
            .unwrap_or_else(|| BASE_RETRY_DELAY * (1u32 << attempt));
        tracing::debug!(
            "HTTP {} (attempt {}/{}); retrying after {:?}",
            status,
            attempt + 1,
            MAX_RETRIES + 1,
            delay
        );
        drop(response);
        tokio::time::sleep(delay).await;
        attempt += 1;
    }
}

/// An error that names its URL without the query, where a page's
/// continuation token or a session goes.
fn without_query(mut e: reqwest::Error) -> reqwest::Error {
    if let Some(url) = e.url_mut() {
        url.set_query(None);
    }
    e
}

/// The JSON of an answer that may hold a token. Unlike
/// `reqwest::Response::json`, its error never quotes the body.
pub(crate) async fn json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> anyhow::Result<T> {
    crate::redact::from_json(response.bytes().await.map_err(without_query)?)
        .context("unexpected answer")
}

/// What an error answer says, as [`crate::redact::provider_error`] shows it.
pub(crate) async fn error_text(response: reqwest::Response) -> String {
    crate::redact::provider_error(&response.text().await.unwrap_or_default())
}

/// Parses a `Retry-After` header value as delta-seconds or an RFC 2822 /
/// IMF-fixdate timestamp, clamped to `0..=MAX_RETRY_AFTER`.
fn retry_after_delay(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER));
    }
    let dt = jiff::fmt::rfc2822::parse(raw).ok()?;
    let delta = dt.timestamp().duration_since(jiff::Timestamp::now());
    let secs = delta.as_secs().max(0) as u64;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    #[test]
    fn retry_after_parses_seconds_and_http_dates_with_cap() {
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("2"));
        assert_eq!(retry_after_delay(&h), Some(Duration::from_secs(2)));

        h.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(retry_after_delay(&h), Some(Duration::ZERO));

        h.insert(RETRY_AFTER, HeaderValue::from_static("999"));
        assert_eq!(retry_after_delay(&h), Some(MAX_RETRY_AFTER));

        let future = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(5))
            .unwrap();
        let formatted =
            jiff::fmt::rfc2822::to_string(&future.to_zoned_datetime(jiff::tz::TimeZone::UTC))
                .unwrap();
        h.insert(RETRY_AFTER, HeaderValue::from_str(&formatted).unwrap());
        let parsed = retry_after_delay(&h).unwrap();
        assert!(parsed <= Duration::from_secs(5), "{parsed:?}");

        h.insert(RETRY_AFTER, HeaderValue::from_static("not-a-delay"));
        assert_eq!(retry_after_delay(&h), None);
    }
}
