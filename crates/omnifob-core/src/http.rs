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

/// When a request that failed may be sent again. A gateway's error does not
/// say whether the server behind it had already done what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retry {
    /// After any failure that may pass, 429 or a 5xx: doing it twice is the
    /// same as once, as for reads, deletes, and grants that can be reused.
    Repeatable,
    /// After 429 alone, which says the request was turned away: it creates
    /// something, or spends a code or token that works only once.
    Once,
}

/// The provider had an answer that says nothing about what was asked: it
/// was overloaded or out of order, and may answer if asked again.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unavailable(String);

/// Whether an answer with `status` may be another one later.
pub(crate) fn may_pass(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

/// The error for an answer with `status`, reading `message`: an
/// [`Unavailable`] when it may pass.
pub(crate) fn answered(status: reqwest::StatusCode, message: String) -> anyhow::Error {
    match may_pass(status.as_u16()) {
        true => Unavailable(message).into(),
        false => anyhow::anyhow!(message),
    }
}

impl Unavailable {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Whether `e` comes from a provider that was not available, or not
    /// reached: no connection, a timeout, an answer cut short.
    pub(crate) fn caused(e: &anyhow::Error) -> bool {
        e.chain().any(|cause| {
            // Transparent, so the chain skips the error it holds.
            if let Some(crate::Error::Other(inner)) = cause.downcast_ref() {
                return Self::caused(inner);
            }
            cause.is::<Self>()
                || cause
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(|e| !e.is_builder())
        })
    }
}

const MAX_RETRIES: u32 = 3;
const BASE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// No attempt starts later than this after the first one, so with the last
/// one's [`TIMEOUT`] an operation takes a minute and a half at most.
const RETRY_BUDGET: Duration = Duration::from_secs(60);

/// Sends a request built by `make`, again while `retry` allows, up to
/// [`MAX_RETRIES`] times within [`RETRY_BUDGET`]. Waits as a `Retry-After`
/// header says (delta-seconds or HTTP-date), else with a short exponential
/// backoff. A wait that does not fit returns the failure at once.
pub(crate) async fn send_with_retry(
    retry: Retry,
    mut make: impl FnMut() -> reqwest::RequestBuilder,
) -> reqwest::Result<reqwest::Response> {
    let started = std::time::Instant::now();
    let mut attempt = 0;
    loop {
        let response = make().send().await.map_err(without_query)?;
        let status = response.status();
        let after = retry_after(response.headers());
        let Some(delay) = retry_delay(retry, status, after, attempt, started.elapsed()) else {
            return Ok(response);
        };
        attempt += 1;
        tracing::debug!("HTTP {status} (attempt {attempt}); retrying after {delay:?}");
        drop(response);
        tokio::time::sleep(delay).await;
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

/// The most of an answer that is read, by what it holds. Each is several
/// times what the largest real one takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Limit {
    /// Tokens, or one object.
    Small,
    /// A page of accounts, projects or the like, of up to a kilobyte each.
    Listing,
    /// A page of 1000 IAM roles, each with a trust policy of up to 8192
    /// characters that URL encoding can triple.
    Policies,
}

impl Limit {
    const fn bytes(self) -> usize {
        match self {
            Limit::Small => 1 << 20,
            Limit::Listing => 16 << 20,
            Limit::Policies => 64 << 20,
        }
    }
}

/// How much of an error answer is read, to show a line of it.
const ERROR_BYTES: usize = 64 << 10;

/// The body of an answer, which fails rather than exceed `limit`.
pub(crate) async fn body(response: reqwest::Response, limit: Limit) -> anyhow::Result<Vec<u8>> {
    let (body, whole) = read(response, limit.bytes()).await?;
    anyhow::ensure!(
        whole,
        "the answer is larger than {} MiB, more than fob reads",
        limit.bytes() >> 20
    );
    Ok(body)
}

/// [`body`] as text.
pub(crate) async fn text(response: reqwest::Response, limit: Limit) -> anyhow::Result<String> {
    let body = body(response, limit).await?;
    Ok(String::from_utf8(body)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Up to `most` bytes of an answer, and whether that is all of it.
async fn read(mut response: reqwest::Response, most: usize) -> reqwest::Result<(Vec<u8>, bool)> {
    let announced = response.content_length().unwrap_or(0);
    let mut body = Vec::with_capacity(usize::try_from(announced).unwrap_or(most).min(most));
    while let Some(chunk) = response.chunk().await.map_err(without_query)? {
        let room = most - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, false));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, true))
}

/// The JSON of an answer that may hold a token. Unlike
/// `reqwest::Response::json`, its error never quotes the body.
pub(crate) async fn json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    limit: Limit,
) -> anyhow::Result<T> {
    crate::redact::from_json(body(response, limit).await?).context("unexpected answer")
}

/// What an error answer says, as [`crate::redact::provider_error`] shows it.
pub(crate) async fn error_text(response: reqwest::Response) -> String {
    let body = read(response, ERROR_BYTES).await.unwrap_or_default().0;
    crate::redact::provider_error(&String::from_utf8_lossy(&body))
}

/// How long to wait before sending a request again after `attempt` retries
/// and `elapsed` time, or `None` to leave it at this answer.
fn retry_delay(
    retry: Retry,
    status: reqwest::StatusCode,
    after: Option<Duration>,
    attempt: u32,
    elapsed: Duration,
) -> Option<Duration> {
    let passes = match status.as_u16() {
        429 => true,
        500 | 502..=504 => retry == Retry::Repeatable,
        _ => false,
    };
    if !passes || attempt >= MAX_RETRIES {
        return None;
    }
    let delay = after.unwrap_or(BASE_RETRY_DELAY * (1u32 << attempt));
    (elapsed.saturating_add(delay) <= RETRY_BUDGET).then_some(delay)
}

/// The `Retry-After` header as delta-seconds or an RFC 2822 / IMF-fixdate
/// timestamp.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let dt = jiff::fmt::rfc2822::parse(raw).ok()?;
    let delta = dt.timestamp().duration_since(jiff::Timestamp::now());
    Some(Duration::from_secs(delta.as_secs().max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    #[test]
    fn only_what_can_be_repeated_is_sent_again() {
        let delay = |retry, status: u16, after: Option<u64>, attempt, elapsed| {
            retry_delay(
                retry,
                reqwest::StatusCode::from_u16(status).unwrap(),
                after.map(Duration::from_secs),
                attempt,
                Duration::from_secs(elapsed),
            )
        };
        for status in [500, 502, 503, 504] {
            assert!(delay(Retry::Repeatable, status, None, 0, 0).is_some());
            assert_eq!(delay(Retry::Once, status, Some(1), 0, 0), None);
        }
        for retry in [Retry::Repeatable, Retry::Once] {
            let backoff = |attempt| delay(retry, 429, None, attempt, 0);
            assert_eq!(backoff(0), Some(BASE_RETRY_DELAY));
            assert_eq!(backoff(2), Some(BASE_RETRY_DELAY * 4));
            assert_eq!(backoff(MAX_RETRIES), None);
            assert_eq!(delay(retry, 400, None, 0, 0), None);
            assert_eq!(delay(retry, 200, None, 0, 0), None);
            // The server's wait is kept to, or not tried at all.
            let secs = |s| Some(Duration::from_secs(s));
            assert_eq!(delay(retry, 429, Some(60), 0, 0), secs(60));
            assert_eq!(delay(retry, 429, Some(61), 0, 0), None);
            assert_eq!(delay(retry, 429, Some(20), 1, 40), secs(20));
            assert_eq!(delay(retry, 429, Some(20), 1, 41), None);
        }
    }

    #[test]
    fn retry_after_parses_seconds_and_http_dates() {
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("2"));
        assert_eq!(retry_after(&h), Some(Duration::from_secs(2)));

        h.insert(RETRY_AFTER, HeaderValue::from_static("0"));
        assert_eq!(retry_after(&h), Some(Duration::ZERO));

        h.insert(RETRY_AFTER, HeaderValue::from_static("999"));
        assert_eq!(retry_after(&h), Some(Duration::from_secs(999)));

        let future = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(5))
            .unwrap();
        let formatted =
            jiff::fmt::rfc2822::to_string(&future.to_zoned_datetime(jiff::tz::TimeZone::UTC))
                .unwrap();
        h.insert(RETRY_AFTER, HeaderValue::from_str(&formatted).unwrap());
        let parsed = retry_after(&h).unwrap();
        assert!(parsed <= Duration::from_secs(5), "{parsed:?}");

        h.insert(RETRY_AFTER, HeaderValue::from_static("not-a-delay"));
        assert_eq!(retry_after(&h), None);
    }
}
