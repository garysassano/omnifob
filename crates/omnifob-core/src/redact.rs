//! Error messages about text that may hold secrets: the config file, stored
//! sign-ins and provider answers.
//!
//! Parsers quote what they could not read, and an answer of the wrong shape
//! may be a new token. Everything here says where and what kind the problem
//! is, with only words that come from omnifob's own code, the names of
//! config keys, or a provider's documented error fields.

use serde::de::DeserializeOwned;
use serde_json::Value;

/// How much of a provider's error message is shown.
const MAX_MESSAGE: usize = 300;

/// Parses JSON that may hold secrets; the error names the place and what was
/// expected there, never what was found.
pub(crate) fn from_json<T: DeserializeOwned>(text: impl AsRef<[u8]>) -> anyhow::Result<T> {
    serde_json::from_slice(text.as_ref()).map_err(|e| anyhow::anyhow!("{}", json_error(&e)))
}

/// A JSON error without the value it is about.
pub(crate) fn json_error(e: &serde_json::Error) -> String {
    let what = match e.classify() {
        serde_json::error::Category::Eof => "it ends early".to_string(),
        serde_json::error::Category::Data => {
            let message = e.to_string();
            // Added by serde_json, and given once below.
            let position = format!(" at line {} column {}", e.line(), e.column());
            let message = message.strip_suffix(&position).unwrap_or(&message);
            without_value(message).unwrap_or_else(|| "unexpected keys or types".to_string())
        }
        _ => "not JSON".to_string(),
    };
    format!("{what} at line {}, column {}", e.line(), e.column())
}

/// serde's own messages with the value they quote taken out, or `None` for
/// any other message. What follows the last `, expected ` is written by the
/// type being read, so a value that holds these words cannot pass as it.
fn without_value(message: &str) -> Option<String> {
    for kind in [
        "invalid type",
        "invalid value",
        "unknown variant",
        "unknown field",
    ] {
        if message
            .strip_prefix(kind)
            .is_some_and(|rest| rest.starts_with([':', ' ']))
        {
            return Some(match message.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{kind}, expected {expected}"),
                None => kind.to_string(),
            });
        }
    }
    // These name a field of the type being read, not one that was found.
    ["missing field `", "duplicate field `", "invalid length "]
        .iter()
        .any(|prefix| message.starts_with(prefix))
        .then(|| message.to_string())
}

/// A TOML error about `text`, the config file, without the line the parsers
/// quote: its position, the key or table there, and what is wrong.
pub(crate) fn toml_error(
    text: &str,
    message: &str,
    span: Option<std::ops::Range<usize>>,
) -> anyhow::Error {
    let doc = text.parse::<toml_edit::DocumentMut>().ok();
    // An unknown key is named, as that is the hint that finds the typo; with
    // valid syntax it is known to be a key.
    let what = if doc.is_some() && message.starts_with("unknown field `") {
        message.to_string()
    } else {
        // The rest are the parser's fixed descriptions of the syntax, and
        // the checks in `config`, which do not quote values that are secret.
        without_value(message).unwrap_or_else(|| message.to_string())
    };
    let Some(start) = span.map(|s| s.start) else {
        return anyhow::anyhow!("{what}");
    };
    let before = text.get(..start).unwrap_or(text);
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line = before.matches('\n').count() + 1;
    let column = before[line_start..].chars().count() + 1;
    let whole_line = text[line_start..].lines().next().unwrap_or_default();
    let subject = match line_subject(whole_line, doc.is_some()) {
        Some(Subject::Key(key)) => format!(", `{key}`"),
        // An integration is read as a whole, so an error about one of its
        // values comes with the place of its table.
        Some(Subject::Table(table)) => {
            match doc.and_then(|doc| key_holding(&doc, &table, message)) {
                Some(key) => format!(", `{key}` in [{table}]"),
                None => format!(", in [{table}]"),
            }
        }
        None => String::new(),
    };
    anyhow::anyhow!("line {line}, column {column}{subject}: {what}")
}

/// The key under `table` whose value is the one serde's `message` quotes,
/// when exactly one is.
fn key_holding(doc: &toml_edit::DocumentMut, table: &str, message: &str) -> Option<String> {
    let (_, rest) = message.split_once([':', '`'])?;
    let (found, _) = rest.rsplit_once(", expected ")?;
    let found = found.trim_start().trim_end_matches('`');
    let mut item = doc.as_item();
    for name in table.split('.') {
        item = item.get(name)?;
    }
    let mut keys = Vec::new();
    keys_holding(item.as_table_like()?, "", found, &mut keys);
    (keys.len() == 1).then(|| keys.remove(0))
}

/// Adds the keys in `table`, and in the tables under it, whose value serde
/// would describe as `found`.
fn keys_holding(
    table: &dyn toml_edit::TableLike,
    prefix: &str,
    found: &str,
    keys: &mut Vec<String>,
) {
    for (key, item) in table.iter() {
        let key = format!("{prefix}{key}");
        let is_found = if let Some(s) = item.as_str() {
            // As a value of the wrong type, or as an unknown variant.
            found == s || found == format!("string {s:?}")
        } else if let Some(i) = item.as_integer() {
            found == format!("integer `{i}")
        } else if let Some(b) = item.as_bool() {
            found == format!("boolean `{b}")
        } else if item.is_float() {
            found.starts_with("floating point ")
        } else if item.is_array() || item.is_array_of_tables() {
            found == "sequence"
        } else {
            found == "map"
        };
        if is_found {
            keys.push(key.clone());
        }
        if let Some(inner) = item.as_table_like() {
            keys_holding(inner, &format!("{key}."), found, keys);
        }
    }
}

/// What a line of the config file is about.
#[derive(Debug, PartialEq, Eq)]
enum Subject {
    Table(String),
    Key(String),
}

/// The table or key a config line is about. In a file with broken syntax
/// (`valid` false) the line may be the middle of a string, so there it is
/// only a key written as omnifob's own are, in lower case with underscores,
/// and followed by a value.
fn line_subject(line: &str, valid: bool) -> Option<Subject> {
    let line = line.trim();
    let bare = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    if valid && line.starts_with('[') {
        let name = line.trim_start_matches('[').split(']').next()?.trim();
        return (!name.is_empty() && name.chars().all(bare))
            .then(|| Subject::Table(name.to_string()));
    }
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    let known = match valid {
        true => key.chars().all(bare),
        false => {
            key.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                && !value.trim().is_empty()
                && !value.starts_with('=')
        }
    };
    (!key.is_empty() && known).then(|| Subject::Key(key.to_string()))
}

/// What an error answer says: the code and message in the fields providers
/// document for them, or else only what kind of body it is.
pub(crate) fn provider_error(body: &str) -> String {
    let text = |value: &Value, key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| !s.is_empty())
    };
    let Ok(answer) = serde_json::from_str::<Value>(body) else {
        return describe_body(body);
    };
    let (code, message) = match answer.get("error") {
        // Google and Azure Resource Manager nest them.
        Some(error @ Value::Object(_)) => (
            text(error, "status").or_else(|| text(error, "code")),
            text(error, "message"),
        ),
        // OAuth (RFC 6749, section 5.2).
        _ => (text(&answer, "error"), text(&answer, "error_description")),
    };
    let said = match (code, message) {
        (Some(code), Some(message)) => format!("{message} ({code})"),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => return describe_body(body),
    };
    match said.char_indices().nth(MAX_MESSAGE) {
        Some((at, _)) => format!("{}...", &said[..at]),
        None => said,
    }
}

/// What kind of body an answer has, without quoting it: enough to tell a
/// proxy's error page from an API that changed.
pub(crate) fn describe_body(body: &str) -> String {
    let start = body.trim_start();
    let html = |tag: &str| {
        start
            .get(..tag.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(tag))
    };
    if start.is_empty() {
        "an empty body".to_string()
    } else if html("<html") || html("<!doctype html") {
        format!("an HTML page of {} bytes", body.len())
    } else if serde_json::from_str::<serde::de::IgnoredAny>(body).is_ok() {
        format!("JSON of an unexpected shape, {} bytes", body.len())
    } else {
        format!("{} bytes that are not JSON", body.len())
    }
}

/// A URL as errors show it: without a user, password, query or fragment,
/// which may hold a secret.
pub(crate) fn url(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), url),
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or_default();
    format!("{scheme}{host}{path}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const SECRET: &str = "sentinel, expected 7f3a";

    #[test]
    fn json_errors_never_quote_a_value() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Shape {
            count: u32,
            #[serde(default)]
            at: Option<jiff::Timestamp>,
            #[serde(default)]
            kind: Option<Kind>,
        }
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum Kind {
            One,
        }
        for (text, says) in [
            (
                format!(r#"{{"count": "{SECRET}"}}"#),
                "invalid type, expected u32",
            ),
            (
                format!(r#"{{"count": 1, "at": "{SECRET}"}}"#),
                "unexpected keys or types",
            ),
            (
                format!(r#"{{"count": 1, "kind": "{SECRET}"}}"#),
                "unknown variant, expected `one`",
            ),
            (
                format!(r#"{{"other": "{SECRET}"}}"#),
                "missing field `count`",
            ),
            (format!(r#"{{"count": {SECRET}"#), "not JSON"),
            (format!(r#"{{"count": "{SECRET}"#), "it ends early"),
        ] {
            let error = format!("{:#}", from_json::<Shape>(&text).unwrap_err());
            assert!(error.starts_with(says), "{says}");
            assert!(error.contains("at line 1, column "), "{says}");
            assert!(!error.contains("sentinel"), "{says}");
        }
    }

    #[test]
    fn toml_errors_name_the_place_and_not_the_line() {
        let error = |text: &str| {
            let e = text.parse::<toml_edit::DocumentMut>().unwrap_err();
            format!("{:#}", toml_error(text, e.message(), e.span()))
        };
        let unquoted = error("a = 1\nclient_secret = sentinel-7f3a\n");
        assert!(unquoted.starts_with("line 2, column 17, `client_secret`: "));
        // Not a key of omnifob's, so it may be anything.
        let unknown = error("a = 1\nSentinel7f3a = x y\n");
        assert!(unknown.starts_with("line 2, column "));
        for error in [unquoted, unknown] {
            assert!(!error.to_lowercase().contains("sentinel"));
            assert!(!error.contains('\n'));
        }
    }

    #[test]
    fn a_line_in_broken_toml_is_not_mistaken_for_a_key() {
        for line in ["MIIabc=", "abc==", "abc = ", "sentinel7 = x", "[secret]"] {
            assert_eq!(line_subject(line, false), None, "{line}");
        }
        let key = |key: &str| Some(Subject::Key(key.to_string()));
        let table = |table: &str| Some(Subject::Table(table.to_string()));
        assert_eq!(line_subject("ttl = x", false), key("ttl"));
        assert_eq!(line_subject("MY_VAR = 1", true), key("MY_VAR"));
        assert_eq!(line_subject(" [a.b] # c", true), table("a.b"));
        assert_eq!(line_subject("[[labels]]", true), table("labels"));
    }

    #[test]
    fn provider_errors_come_from_documented_fields_only() {
        for (body, says) in [
            (
                r#"{"error":{"code":403,"message":"No\naccess","status":"PERMISSION_DENIED","details":["sentinel"]}}"#,
                "No access (PERMISSION_DENIED)",
            ),
            (
                r#"{"error":{"code":"AuthorizationFailed","message":"No access"}}"#,
                "No access (AuthorizationFailed)",
            ),
            (
                r#"{"error":"invalid_grant","error_description":"It ended","access_token":"sentinel"}"#,
                "It ended (invalid_grant)",
            ),
            (
                r#"{"access_token":"sentinel"}"#,
                "JSON of an unexpected shape, 27 bytes",
            ),
            ("<!DOCTYPE html><p>sentinel", "an HTML page of 26 bytes"),
            ("sentinel", "8 bytes that are not JSON"),
            (" \n", "an empty body"),
        ] {
            assert_eq!(provider_error(body), says);
        }
        let long = format!(r#"{{"error":"{}"}}"#, "é".repeat(400));
        assert_eq!(provider_error(&long).chars().count(), MAX_MESSAGE + 3);
    }

    #[test]
    fn urls_lose_the_parts_that_may_hold_a_secret() {
        for (from, to) in [
            (
                "https://u:sentinel@h.test/p?k=sentinel#s",
                "https://h.test/p",
            ),
            ("http://h.test:8080/p/q", "http://h.test:8080/p/q"),
            ("https://h.test?k=sentinel", "https://h.test"),
            ("not a url", "not a url"),
            ("u:sentinel@h", "h"),
        ] {
            assert_eq!(url(from), to);
        }
    }
}
