//! The log subscriber, which keeps secrets out of `OMNIFOB_LOG` output,
//! formats omnifob's own warnings as `fob: warning: ...`, and collects them
//! for `--json` output.

use std::fmt;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

/// A warning emitted during this run, collected for `--json` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Warning {
    pub(crate) message: String,
    pub(crate) integration: Option<String>,
    pub(crate) run: Option<String>,
}

impl Warning {
    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("message".into(), json!(self.message));
        if let Some(integration) = &self.integration {
            obj.insert("integration".into(), json!(integration));
        }
        if let Some(run) = &self.run {
            obj.insert("run".into(), json!(run));
        }
        serde_json::Value::Object(obj)
    }
}

/// Shared collector for the process-wide subscriber installed in `main`.
fn global_warnings() -> &'static Arc<Mutex<Vec<Warning>>> {
    static WARNINGS: OnceLock<Arc<Mutex<Vec<Warning>>>> = OnceLock::new();
    WARNINGS.get_or_init(|| Arc::new(Mutex::new(Vec::new())))
}

/// Every warning emitted by omnifob so far in this run, as JSON objects.
pub(crate) fn warnings_json() -> Vec<serde_json::Value> {
    global_warnings()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(Warning::to_json)
        .collect()
}

/// Whether `target` belongs to omnifob's own crates (`omnifob` or `omnifob_core`).
pub(crate) fn is_omnifob_target(target: &str) -> bool {
    let krate = target.split("::").next().unwrap_or(target);
    matches!(krate, "omnifob" | "omnifob_core")
}

/// Captures `WARN`-level events from omnifob's own crates, recording them for
/// `--json` output and (when `OMNIFOB_LOG` is not set) printing each as
/// `fob: warning: <message>`.
struct WarningLayer<W> {
    writer: W,
    print: bool,
    collected: Arc<Mutex<Vec<Warning>>>,
}

#[derive(Default)]
struct WarningVisitor {
    message: Option<String>,
    integration: Option<String>,
    run: Option<String>,
}

impl Visit for WarningVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = Some(value.to_string()),
            "integration" => self.integration = Some(value.to_string()),
            "run" => self.run = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message = Some(format!("{value:?}")),
            "integration" => self.integration = Some(format!("{value:?}")),
            "run" => self.run = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

impl<S, W> Layer<S> for WarningLayer<W>
where
    S: Subscriber,
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() != Level::WARN || !is_omnifob_target(meta.target()) {
            return;
        }
        let mut visitor = WarningVisitor::default();
        event.record(&mut visitor);
        let Some(message) = visitor.message else {
            return;
        };
        if self.print {
            let mut out = self.writer.make_writer();
            let _ = writeln!(out, "fob: warning: {message}");
        }
        let warning = Warning {
            message,
            integration: visitor.integration,
            run: visitor.run,
        };
        let mut collected = self.collected.lock().unwrap_or_else(|e| e.into_inner());
        if !collected.contains(&warning) {
            collected.push(warning);
        }
    }
}

/// The log subscriber installed in `main`:
///
/// - When `OMNIFOB_LOG` is unset or empty, omnifob's own `WARN` events print as
///   `fob: warning: <message>` without a Rust module target, and other `WARN` /
///   `ERROR` events use the standard format.
/// - When `OMNIFOB_LOG` is set, the standard tracing format with targets and
///   levels is used so debugging output keeps its full context.
/// - Either way, omnifob `WARN` events are collected for `--json` output, and
///   trace events from the HTTP and signing crates, which can dump whole
///   requests and responses, headers and bodies included (role credentials,
///   Identity Center tokens, web identity tokens, bearer tokens, DPoP proofs),
///   are dropped whatever `OMNIFOB_LOG` asks for, so no secret reaches the log.
pub(crate) fn init_logging() {
    use tracing_subscriber::util::SubscriberInitExt;
    let raw = std::env::var("OMNIFOB_LOG").ok();
    let custom_filter = raw.as_deref().is_some_and(|v| !v.trim().is_empty());
    let filter = if custom_filter {
        tracing_subscriber::EnvFilter::try_from_env("OMNIFOB_LOG").unwrap_or_else(|_| "warn".into())
    } else {
        "warn".into()
    };
    build_subscriber(
        filter,
        custom_filter,
        std::io::stderr,
        Arc::clone(global_warnings()),
    )
    .init();
}

pub(crate) fn build_subscriber<W>(
    filter: tracing_subscriber::EnvFilter,
    debug_format: bool,
    writer: W,
    collected: Arc<Mutex<Vec<Warning>>>,
) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Clone + Send + Sync + 'static,
{
    // Collected whatever `OMNIFOB_LOG` shows.
    let warn_layer = WarningLayer {
        writer: writer.clone(),
        print: !debug_format,
        collected,
    }
    .with_filter(tracing_subscriber::filter::LevelFilter::WARN);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(colors_on_stderr())
        .without_time()
        .with_filter(tracing_subscriber::filter::filter_fn(move |meta| {
            // In default mode, omnifob's WARN events are printed by WarningLayer
            // as `fob: warning: <message>` instead of `WARN target: <message>`.
            debug_format || *meta.level() != Level::WARN || !is_omnifob_target(meta.target())
        }))
        .with_filter(filter);

    tracing_subscriber::registry()
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            !logs_http_bodies(meta)
        }))
        .with(warn_layer)
        .with(fmt_layer)
}

/// Whether stderr takes colour: a terminal, without `NO_COLOR`, and not a
/// coding agent's, whose transcript would keep the escape codes.
pub(crate) fn colors_on_stderr() -> bool {
    use std::io::IsTerminal;
    std::io::stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && !crate::agent::active()
}

/// Whether stdout takes colour: a terminal, without `NO_COLOR`, and not a
/// coding agent's, whose transcript would keep the escape codes.
pub(crate) fn colors_on_stdout() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && !crate::agent::active()
}

/// Whether a log event may hold whole HTTP requests or responses: the AWS
/// SDK's orchestrator logs them, bodies and headers included, at trace
/// level, and SigV4 logs the request it signs.
pub(crate) fn logs_http_bodies(meta: &tracing::Metadata<'_>) -> bool {
    sdk_logs_http_bodies(meta.target(), *meta.level())
}

/// The crates whose trace events are never logged: the AWS SDK's runtime
/// and signing crates, and the HTTP stack under them and under `reqwest`.
/// Whole crates, not the modules known to dump requests today, so a new
/// dump in an update stays out of the log too. Their debug events are kept:
/// none of them carries headers or bodies.
const HTTP_CRATES: &[&str] = &[
    "aws_sigv4",
    "aws_runtime",
    "hyper",
    "hyper_util",
    "h2",
    "reqwest",
];

pub(crate) fn sdk_logs_http_bodies(target: &str, level: tracing::Level) -> bool {
    if level != tracing::Level::TRACE {
        return false;
    }
    let krate = target.split("::").next().unwrap_or(target);
    krate.starts_with("aws_smithy_") || HTTP_CRATES.contains(&krate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sdks_request_and_response_dumps_are_never_logged() {
        use tracing::Level;
        for target in [
            "aws_smithy_runtime::client::orchestrator",
            "aws_smithy_runtime::client::orchestrator::http",
            "aws_smithy_http_client::client",
            "aws_smithy_runtime_api",
            "aws_sigv4::http_request::sign",
            "aws_runtime::auth::sigv4",
            "hyper::proto::h1::io",
            "hyper_util::client::legacy::pool",
            "h2::codec::framed_write",
            "reqwest::connect",
            "reqwest",
        ] {
            assert!(sdk_logs_http_bodies(target, Level::TRACE), "{target}");
            assert!(!sdk_logs_http_bodies(target, Level::DEBUG), "{target}");
        }
        for target in [
            "omnifob_core::providers::aws::sso",
            "omnifob",
            "hyperlocal",
            "h2o",
            "reqwest_middleware",
            "aws_config::sso",
        ] {
            assert!(!sdk_logs_http_bodies(target, Level::TRACE), "{target}");
        }
    }

    /// The subscriber `main` installs drops the HTTP crates' trace events even when
    /// `OMNIFOB_LOG` asks for everything at trace level.
    #[test]
    fn the_log_subscriber_drops_the_sdks_dumps() {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let subscriber = build_subscriber(
            "trace".into(),
            true,
            move || writer.clone(),
            Arc::clone(&collected),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!(
                target: "aws_smithy_runtime::client::orchestrator",
                "transmitting request with secret-request-body"
            );
            tracing::trace!(
                target: "aws_smithy_runtime::client::orchestrator::http",
                "read HTTP response body secret-response-body"
            );
            tracing::trace!(
                target: "aws_sigv4::http_request::sign",
                "signing request with secret-signed-header"
            );
            tracing::trace!(target: "hyper::proto::h1::io", "secret-hyper-bytes");
            tracing::trace!(target: "hyper_util::client::legacy", "secret-pool");
            tracing::trace!(target: "h2::codec::framed_read", "secret-h2-frame");
            tracing::trace!(target: "reqwest::connect", "secret-reqwest");
            tracing::trace!(target: "aws_runtime::auth", "secret-aws-runtime");
            tracing::debug!(
                target: "aws_smithy_runtime::client::orchestrator",
                "beginning attempt #1"
            );
            tracing::trace!(target: "omnifob_core::providers::aws::sso", "our own trace");
        });
        let log = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(!log.contains("secret-request-body"), "{log}");
        assert!(!log.contains("secret-response-body"), "{log}");
        for secret in [
            "secret-signed-header",
            "secret-hyper-bytes",
            "secret-pool",
            "secret-h2-frame",
            "secret-reqwest",
            "secret-aws-runtime",
        ] {
            assert!(!log.contains(secret), "{secret} in {log}");
        }
        assert!(log.contains("beginning attempt #1"), "{log}");
        assert!(log.contains("our own trace"), "{log}");
    }

    #[test]
    fn omnifob_warnings_format_as_fob_warning_and_are_collected() {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let subscriber = build_subscriber(
            "warn".into(),
            false,
            move || writer.clone(),
            Arc::clone(&collected),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                target: "omnifob_core::store",
                integration = "acme",
                run = "fob login acme",
                "ignoring keychain entry 'aws-sso/acme/token'"
            );
            tracing::warn!(target: "omnifob::sync", "something minor happened");
            tracing::warn!(target: "other_crate::net", "third-party warning");
        });
        let log = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("fob: warning: ignoring keychain entry 'aws-sso/acme/token'\n"),
            "{log}"
        );
        assert!(
            !log.contains("omnifob_core::store"),
            "module target should not appear in default warning format: {log}"
        );
        assert!(
            log.contains("fob: warning: something minor happened\n"),
            "{log}"
        );
        // Third-party warnings still come through the standard fmt layer.
        assert!(log.contains("third-party warning"), "{log}");
        assert!(!log.contains("fob: warning: third-party warning"), "{log}");

        let warnings = collected.lock().unwrap().clone();
        assert_eq!(
            warnings,
            vec![
                Warning {
                    message: "ignoring keychain entry 'aws-sso/acme/token'".into(),
                    integration: Some("acme".into()),
                    run: Some("fob login acme".into()),
                },
                Warning {
                    message: "something minor happened".into(),
                    integration: None,
                    run: None,
                },
            ]
        );
    }

    #[test]
    fn debug_format_keeps_tracing_targets_and_still_collects_warnings() {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let subscriber = build_subscriber(
            "warn".into(),
            true,
            move || writer.clone(),
            Arc::clone(&collected),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "omnifob_core::store", "debug warning");
        });
        let log = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("omnifob_core::store"), "{log}");
        assert!(log.contains("debug warning"), "{log}");
        assert!(!log.contains("fob: warning:"), "{log}");
        assert_eq!(collected.lock().unwrap().len(), 1);
    }
}
