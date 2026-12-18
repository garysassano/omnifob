//! The AWS integrations (`aws-sso`, `aws-iam`, `aws-login`) and what they
//! share: STS, console sign-in, partitions and endpoint overrides.

pub mod console;
pub mod cross_partition;
pub mod discover;
pub mod iam;
pub mod login;
pub mod partition;
pub mod sso;
pub mod sts;

use aws_sdk_sts::config::http::HttpResponse;
use aws_sdk_sts::error::{ProvideErrorMetadata, SdkError};

/// The behavior version of every AWS client fob builds, pinned rather than
/// `latest()`, so an SDK update changes no default unnoticed.
///
/// `v2026_12_14` retries `ExpiredToken` after invalidating the resolved
/// identity, for a credentials provider that can refresh. fob's clients hold
/// fixed credentials, or send a web identity token in the request, so the
/// retry repeats the refused values; fob itself starts a new session or gets
/// a new token instead. When this stops compiling, decide again with the
/// versions between.
#[allow(deprecated)]
pub(crate) fn behavior_version() -> aws_sdk_sts::config::BehaviorVersion {
    aws_sdk_sts::config::BehaviorVersion::v2026_11_17()
}

/// Where every AWS call goes, for tests: the current context's
/// [`Endpoints::aws`](crate::Endpoints::aws), from `OMNIFOB_AWS_ENDPOINT`.
pub(crate) fn endpoint_override() -> Option<String> {
    crate::Context::current().endpoints().aws.clone()
}

/// Where to send the calls of one AWS API: `OMNIFOB_AWS_ENDPOINT`, else the
/// service's own variable (`AWS_ENDPOINT_URL_SSO_OIDC`, `AWS_ENDPOINT_URL_SSO`,
/// `AWS_ENDPOINT_URL_STS`, `AWS_ENDPOINT_URL_SIGNIN` or `AWS_ENDPOINT_URL_IAM`), which points the AWS
/// CLI at a VPC endpoint whose private DNS is off, as the current context's
/// [`Endpoints`](crate::Endpoints) hold them.
pub(crate) fn service_endpoint(variable: &str) -> Option<String> {
    crate::Context::current()
        .endpoints()
        .aws_service(variable)
        .map(str::to_string)
}

/// Points an AWS SDK client's config at the API's endpoint: the URL
/// [`service_endpoint`] gives, or else the SDK's own, dual-stack or FIPS as
/// `AWS_USE_DUALSTACK_ENDPOINT` and `AWS_USE_FIPS_ENDPOINT` ask. The SDKs
/// refuse FIPS or dual-stack with a custom URL, so the flags go only
/// without one; and like them, omnifob does not fall back to IPv4 where a
/// Region has no dual-stack endpoint.
macro_rules! aws_endpoint {
    ($config:expr, $variable:expr) => {{
        let config = $config;
        match crate::providers::aws::service_endpoint($variable) {
            Some(url) => config.endpoint_url(url),
            None => {
                let cx = crate::Context::current();
                let endpoints = cx.endpoints();
                config
                    .use_dual_stack(endpoints.aws_dual_stack)
                    .use_fips(endpoints.aws_fips)
            }
        }
    }};
}
pub(crate) use aws_endpoint;

/// The JSON body of an error answer, when it has one.
pub(crate) fn error_body<E>(e: &SdkError<E, HttpResponse>) -> Option<serde_json::Value> {
    serde_json::from_slice(e.raw_response()?.body().bytes()?).ok()
}

/// An SDK error as the user sees it: for an answer from the service, its
/// code, description, reason and request ID on one line. Never through the
/// SDK's `DisplayErrorContext` or `Debug`, which print the whole response:
/// one that does not parse may hold the credentials that were asked for.
pub(crate) fn describe_error<E>(e: &SdkError<E, HttpResponse>) -> String
where
    E: std::error::Error + ProvideErrorMetadata + 'static,
{
    let unreadable = |status| format!("AWS gave an answer that could not be read (HTTP {status})");
    let mut text = match e {
        // A success is an error only when its body does not parse.
        SdkError::ServiceError(service) if service.raw().status().is_success() => {
            unreadable(service.raw().status())
        }
        SdkError::ServiceError(service) => {
            let body = error_body(e);
            let field = |key: &str| {
                body.as_ref()
                    .and_then(|b| b.get(key))
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
            };
            let mut text = match service.err().code() {
                Some(code) => code.to_string(),
                None => format!("an error (HTTP {})", service.raw().status()),
            };
            if let Some(description) = service
                .err()
                .message()
                .map(str::to_string)
                .or_else(|| field("error_description"))
                .or_else(|| field("message"))
            {
                text.push_str(&format!(": {description}"));
            }
            if let Some(reason) = field("reason") {
                text.push_str(&format!(" ({reason})"));
            }
            text
        }
        // The parser's error may quote the answer, so only its status.
        SdkError::ResponseError(response) => unreadable(response.raw().status()),
        // No answer came: the request could not be made, sent or finished.
        _ => {
            let chain = std::iter::successors(Some(e as &dyn std::error::Error), |e| e.source());
            chain
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(": ")
        }
    };
    if let Some(id) = aws_sdk_sts::operation::RequestId::request_id(e) {
        text.push_str(&format!(" [request ID {id}]"));
    }
    text
}

/// The error for a call that failed, reading `message`: an
/// [`Unavailable`](crate::http::Unavailable) when AWS was not reached, was
/// out of order or throttled it.
pub(crate) fn call_failed<E>(e: &SdkError<E, HttpResponse>, message: String) -> anyhow::Error
where
    E: ProvideErrorMetadata,
{
    let throttled = |code: &str| {
        let code = code.to_ascii_lowercase();
        code.contains("throttl")
            || code.contains("toomanyrequests")
            || code.contains("requestlimitexceeded")
            || code.contains("slowdown")
    };
    let may_pass = match e {
        SdkError::DispatchFailure(failure) => !failure.is_user(),
        SdkError::TimeoutError(_) => true,
        SdkError::ResponseError(response) => {
            crate::http::may_pass(response.raw().status().as_u16())
        }
        SdkError::ServiceError(service) => {
            crate::http::may_pass(service.raw().status().as_u16())
                || service.err().code().is_some_and(throttled)
        }
        _ => false,
    };
    match may_pass {
        true => crate::http::Unavailable::new(message).into(),
        false => anyhow::anyhow!(message),
    }
}

/// The `RoleSessionName` of a role whose config names none: `omnifob`, or
/// `omnifob-agent` when `[agent] mark = true` is opted in for a coding agent.
pub(crate) fn default_session_name() -> &'static str {
    if crate::Context::current().mark_agent() {
        "omnifob-agent"
    } else {
        "omnifob"
    }
}
