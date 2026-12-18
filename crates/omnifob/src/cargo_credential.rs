//! `fob --cargo-plugin`: Cargo's credential provider protocol v1, serving
//! crates.io and private Cargo registry tokens straight from omnifob.
//!
//! Cargo invokes `<binary> --cargo-plugin` and exchanges single-line JSON
//! messages over stdin and stdout (The Cargo Book, "Credential Provider
//! Protocol"). Additional arguments configured in `~/.cargo/config.toml`
//! (such as a profile id or `--config <path>`) arrive in the request's `args`
//! field.
//!
//! Only `get` is answered; `login` and `logout` return
//! `operation-not-supported`, since tokens come only from `fob login`. With no
//! profile named in `args`, omnifob serves crates.io's index URLs when one
//! integration exports `CARGO_REGISTRY_TOKEN`, and returns `url-not-supported`
//! for other registries so Cargo tries its next provider.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jiff::Timestamp;
use omnifob_core::profile::ProfileCache;
use omnifob_core::{Config, Credentials, Integration, Profile, paths, providers};
use serde_json::{Value, json};

use crate::profiles_file;

const PROTOCOL_VERSION_1: u64 = 1;

/// One request line sent by Cargo on stdin.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) v: u64,
    pub(crate) index_url: String,
    pub(crate) registry_name: Option<String>,
    pub(crate) kind: String,
    pub(crate) args: Vec<String>,
}

impl Request {
    fn parse(line: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
        let v = value
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing protocol version `v`".to_string())?;
        let kind = value
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing request `kind`".to_string())?
            .to_string();
        let registry = value
            .get("registry")
            .and_then(Value::as_object)
            .ok_or_else(|| "missing `registry` object".to_string())?;
        let index_url = registry
            .get("index-url")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing `registry.index-url`".to_string())?
            .to_string();
        let registry_name = registry
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string);
        let args = match value.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| "`args` entries must be strings".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err("`args` must be an array".to_string()),
        };
        Ok(Self {
            v,
            index_url,
            registry_name,
            kind,
            args,
        })
    }
}

/// Success payload inside `{"Ok": ...}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OkResponse {
    Get {
        token: String,
        cache: CacheControl,
        operation_independent: bool,
    },
}

/// Cache policy for a returned token.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CacheControl {
    Session,
    Expires { expiration: i64 },
}

/// Error payload inside `{"Err": ...}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ErrResponse {
    UrlNotSupported,
    NotFound,
    OperationNotSupported,
    Other {
        message: String,
        caused_by: Vec<String>,
    },
}

impl ErrResponse {
    fn other(message: impl Into<String>) -> Self {
        Self::Other {
            message: message.into(),
            caused_by: Vec::new(),
        }
    }

    fn from_anyhow(err: &anyhow::Error) -> Self {
        let mut chain = err.chain().map(ToString::to_string);
        let message = chain.next().unwrap_or_else(|| "unknown error".to_string());
        Self::Other {
            message,
            caused_by: chain.collect(),
        }
    }
}

/// Serialises a protocol response in Cargo's `{"Ok": ...}` / `{"Err": ...}`
/// wire format.
pub(crate) fn response_json(response: &Result<OkResponse, ErrResponse>) -> Value {
    match response {
        Ok(OkResponse::Get {
            token,
            cache,
            operation_independent,
        }) => {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".into(), "get".into());
            obj.insert("token".into(), token.as_str().into());
            match cache {
                CacheControl::Session => {
                    obj.insert("cache".into(), "session".into());
                }
                CacheControl::Expires { expiration } => {
                    obj.insert("cache".into(), "expires".into());
                    obj.insert("expiration".into(), (*expiration).into());
                }
            }
            obj.insert(
                "operation_independent".into(),
                (*operation_independent).into(),
            );
            json!({ "Ok": Value::Object(obj) })
        }
        Err(ErrResponse::UrlNotSupported) => json!({ "Err": { "kind": "url-not-supported" } }),
        Err(ErrResponse::NotFound) => json!({ "Err": { "kind": "not-found" } }),
        Err(ErrResponse::OperationNotSupported) => {
            json!({ "Err": { "kind": "operation-not-supported" } })
        }
        Err(ErrResponse::Other { message, caused_by }) => {
            let mut obj = serde_json::Map::new();
            obj.insert("kind".into(), "other".into());
            obj.insert("message".into(), message.as_str().into());
            if !caused_by.is_empty() {
                obj.insert("caused-by".into(), json!(caused_by));
            }
            json!({ "Err": Value::Object(obj) })
        }
    }
}

/// Whether `index_url` is one of crates.io's index URLs (sparse or git).
pub(crate) fn is_crates_io(index_url: &str) -> bool {
    let normalized = index_url.trim().trim_end_matches('/');
    normalized.eq_ignore_ascii_case("sparse+https://index.crates.io")
        || normalized.eq_ignore_ascii_case("https://github.com/rust-lang/crates.io-index")
}

/// Cargo's environment variable name for a named alternative registry:
/// `CARGO_REGISTRIES_<UPPER_SNAKE>_TOKEN`.
pub(crate) fn registry_token_var(name: &str) -> String {
    let upper: String = name
        .chars()
        .map(|c| match c {
            '-' => '_',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    format!("CARGO_REGISTRIES_{upper}_TOKEN")
}

/// Parses arguments passed via Cargo's `args` array (from `[credential-alias]`
/// or `credential-provider = ["fob", ...]`).
pub(crate) fn parse_args(args: &[String]) -> Result<(Option<PathBuf>, Option<String>), String> {
    let mut config: Option<PathBuf> = None;
    let mut words: Vec<&str> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--config" {
            let path = iter
                .next()
                .ok_or_else(|| "--config requires a path".to_string())?;
            config = Some(PathBuf::from(path));
        } else if let Some(path) = arg.strip_prefix("--config=") {
            if path.is_empty() {
                return Err("--config requires a path".to_string());
            }
            config = Some(PathBuf::from(path));
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown argument '{arg}' in Cargo credential-provider configuration; pass at most a profile id and optional --config <path>"
            ));
        } else {
            words.push(arg.as_str());
        }
    }
    let query = (!words.is_empty()).then(|| words.join(" "));
    Ok((config, query))
}

/// Profiles in `config` whose `token` integration exports `CARGO_REGISTRY_TOKEN`.
fn crates_io_profiles(config: &Config) -> Vec<Profile> {
    let mut profiles = Vec::new();
    for (name, integration) in &config.integrations {
        let Integration::Token(token_cfg) = integration else {
            continue;
        };
        let sets_crates_io = providers::token::secrets(token_cfg)
            .ok()
            .is_some_and(|secrets| {
                secrets
                    .iter()
                    .any(|(_, vars)| vars.iter().any(|v| v == "CARGO_REGISTRY_TOKEN"))
            });
        if sets_crates_io {
            profiles.extend(providers::token::discover(name, token_cfg));
        }
    }
    profiles
}

/// Selects a profile matching `query` from the profile cache, falling back to
/// offline discovery of integrations in `config` when the cache has no match
/// (for example, right after `fob add` before a sync).
fn select_profile(
    config: &Config,
    cache: &ProfileCache,
    query: &str,
    agent: bool,
) -> Result<Profile, ErrResponse> {
    let mut all: Vec<Profile> = cache.all().cloned().collect();
    for (name, integration) in &config.integrations {
        if !all.iter().any(|p| p.integration == *name)
            && let Ok(offline) = providers::discover_offline(name, integration, &[])
        {
            all.extend(offline.profiles);
        }
    }
    if let Some(exact) = all.iter().find(|p| p.id == query) {
        return Ok(exact.clone());
    }
    if agent {
        return Err(ErrResponse::other(format!(
            "profile '{query}' not found; under a coding agent, name the full profile id in Cargo's credential-provider"
        )));
    }
    let mut temp_cache = ProfileCache::default();
    for p in all {
        temp_cache
            .integrations
            .entry(p.integration.clone())
            .or_insert_with(|| omnifob_core::profile::SyncedProfiles {
                synced_at: Timestamp::UNIX_EPOCH,
                revision: 0,
                source: None,
                config_file: None,
                profiles: Vec::new(),
            })
            .profiles
            .push(p);
    }
    let matches = temp_cache.find(query);
    match matches.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(ErrResponse::other(format!(
            "no profile matches '{query}'; run `fob list` to see available profiles"
        ))),
        several => {
            let ids: Vec<&str> = several.iter().map(|p| p.id.as_str()).collect();
            Err(ErrResponse::other(format!(
                "'{query}' matches several profiles ({}); name one full profile id in Cargo's credential-provider",
                ids.join(", ")
            )))
        }
    }
}

/// Extracts the registry token from `creds`: `CARGO_REGISTRIES_<NAME>_TOKEN`
/// for a named alternative registry, else `CARGO_REGISTRY_TOKEN`, else the
/// sole exported variable for single-secret custom integrations.
pub(crate) fn extract_token(
    profile_id: &str,
    creds: &Credentials,
    registry_name: Option<&str>,
) -> Result<String, ErrResponse> {
    if let Some(name) = registry_name
        && name != "crates-io"
    {
        let var = registry_token_var(name);
        if let Some(token) = creds.env.get(&var) {
            return Ok(token.clone());
        }
    }
    if let Some(token) = creds.env.get("CARGO_REGISTRY_TOKEN") {
        return Ok(token.clone());
    }
    if creds.env.len() == 1
        && let Some(token) = creds.env.values().next()
    {
        return Ok(token.clone());
    }
    let expected = match registry_name {
        Some(name) if name != "crates-io" => {
            format!("{} or CARGO_REGISTRY_TOKEN", registry_token_var(name))
        }
        _ => "CARGO_REGISTRY_TOKEN".to_string(),
    };
    Err(ErrResponse::other(format!(
        "profile '{profile_id}' does not export {expected}"
    )))
}

/// Answers one Cargo credential provider request.
pub(crate) async fn handle_request(
    request: &Request,
    default_config: Option<&Path>,
    agent: bool,
) -> Result<OkResponse, ErrResponse> {
    if request.v != PROTOCOL_VERSION_1 {
        return Err(ErrResponse::other(format!(
            "unsupported Cargo credential provider protocol version {}",
            request.v
        )));
    }
    if request.kind != "get" {
        return Err(ErrResponse::OperationNotSupported);
    }
    let (arg_config, query) = parse_args(&request.args).map_err(ErrResponse::other)?;
    if query.is_none() && !is_crates_io(&request.index_url) {
        return Err(ErrResponse::UrlNotSupported);
    }
    let explicit_config = arg_config.as_deref().or(default_config);
    let config_path = match explicit_config {
        Some(path) => {
            if matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                return Err(ErrResponse::other(format!(
                    "the config file {} does not exist",
                    path.display()
                )));
            }
            path.to_path_buf()
        }
        None => paths::config_file().map_err(|e| ErrResponse::from_anyhow(&e))?,
    };
    let config = Config::load(&config_path).map_err(|e| ErrResponse::from_anyhow(&e))?;
    let profile = match query {
        Some(query) => {
            let cache = profiles_file()
                .and_then(|file| ProfileCache::load(&file))
                .map(|stored| providers::active_profiles(&config, &stored))
                .unwrap_or_default();
            select_profile(&config, &cache, &query, agent)?
        }
        None => {
            let profiles = crates_io_profiles(&config);
            match profiles.as_slice() {
                [] => return Err(ErrResponse::NotFound),
                [only] => only.clone(),
                several => {
                    let ids: Vec<&str> = several.iter().map(|p| p.id.as_str()).collect();
                    return Err(ErrResponse::other(format!(
                        "several crates.io profiles are configured ({}); name one in ~/.cargo/config.toml: credential-provider = [\"fob\", \"<profile>\"]",
                        ids.join(", ")
                    )));
                }
            }
        }
    };
    if agent && !config.agent.allows(&profile.id) {
        return Err(ErrResponse::other(format!(
            "{} is not open to agents ([agent] profiles in the config); ask the user to run the cargo command",
            profile.id
        )));
    }
    let ttl = config
        .agent
        .max_ttl
        .filter(|_| agent)
        .and_then(|max| providers::capped_ttl(&config, &profile, None, max));
    let creds = providers::credentials(&config, &profile, true, ttl)
        .await
        .map_err(|e| ErrResponse::from_anyhow(&anyhow::Error::from(e)))?;
    let token = extract_token(&profile.id, &creds, request.registry_name.as_deref())?;
    crate::record_use(&profile.id);
    if config.audit.enabled {
        let entry = omnifob_core::audit::Entry {
            timestamp: Timestamp::now(),
            command: "cargo-credential",
            profile: &profile.id,
            integration: &profile.integration,
            agent: crate::agent::marker(),
            via: "cargo-credential",
            expires_at: creds.expires_at,
            token_id: creds.token_id.as_deref(),
        };
        if let Err(e) = omnifob_core::audit::record(&entry) {
            tracing::warn!("could not write the audit log: {e:#}");
        }
    }
    let cache = match creds.expires_at {
        Some(at) => CacheControl::Expires {
            expiration: at.as_second(),
        },
        None => CacheControl::Session,
    };
    Ok(OkResponse::Get {
        token,
        cache,
        operation_independent: true,
    })
}

/// The longest request read, without its newline. Cargo's requests are a
/// few hundred bytes.
const MAX_REQUEST: usize = 1 << 20;

/// One line of Cargo's protocol.
enum Frame {
    Line(Vec<u8>),
    /// Longer than [`MAX_REQUEST`]; it was skipped up to its newline without
    /// being kept, so the next request is read as Cargo sent it.
    TooLong,
    End,
}

fn next_request(input: &mut impl BufRead) -> std::io::Result<Frame> {
    let mut line = Vec::new();
    if (&mut *input)
        .take(MAX_REQUEST as u64 + 1)
        .read_until(b'\n', &mut line)?
        == 0
    {
        return Ok(Frame::End);
    }
    if line.last() == Some(&b'\n') || line.len() <= MAX_REQUEST {
        return Ok(Frame::Line(line));
    }
    loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() {
            break;
        }
        match buffer.iter().position(|&b| b == b'\n') {
            Some(at) => {
                input.consume(at + 1);
                break;
            }
            None => {
                let len = buffer.len();
                input.consume(len);
            }
        }
    }
    Ok(Frame::TooLong)
}

/// Runs the Cargo credential provider protocol v1 loop on `input` and `output`.
pub(crate) async fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    default_config: Option<&Path>,
    agent: bool,
) -> anyhow::Result<()> {
    serde_json::to_writer(&mut output, &json!({ "v": [PROTOCOL_VERSION_1] }))?;
    writeln!(output)?;
    output.flush()?;

    loop {
        let response: Result<OkResponse, ErrResponse> = match next_request(&mut input)? {
            Frame::End => return Ok(()),
            Frame::TooLong => Err(ErrResponse::other(format!(
                "invalid Cargo credential request: longer than {} KiB",
                MAX_REQUEST >> 10
            ))),
            Frame::Line(bytes) => match std::str::from_utf8(&bytes) {
                Err(_) => Err(ErrResponse::other(
                    "invalid Cargo credential request: not UTF-8".to_string(),
                )),
                Ok(line) => match Request::parse(line) {
                    Ok(request) => handle_request(&request, default_config, agent).await,
                    Err(e) => Err(ErrResponse::other(format!(
                        "invalid Cargo credential request: {e}"
                    ))),
                },
            },
        };
        serde_json::to_writer(&mut output, &response_json(&response))?;
        writeln!(output)?;
        output.flush()?;
    }
}

/// Entry point for `fob --cargo-plugin`.
pub(crate) async fn run(default_config: Option<&Path>) -> anyhow::Result<ExitCode> {
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    serve(stdin, stdout, default_config, crate::agent::active()).await?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Each line gets one answer, however long or malformed, and the one
    /// after it is read as sent.
    #[tokio::test]
    async fn every_request_gets_one_answer_within_the_limit() {
        let mut input = Vec::new();
        // Just over the limit, then exactly at it: both are refused as
        // requests, but only the first for its length.
        input.extend(vec![b'x'; MAX_REQUEST + 1]);
        input.push(b'\n');
        input.extend(vec![b' '; MAX_REQUEST]);
        input.push(b'\n');
        input.extend(b"{\"v\":1,\"secret\xff\":0}\n");
        // The last line has no newline.
        input.extend(b"{}");
        let mut output = Vec::new();
        serve(input.as_slice(), &mut output, None, false)
            .await
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        let answers: Vec<Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let messages: Vec<&str> = answers[1..]
            .iter()
            .map(|a| a["Err"]["message"].as_str().unwrap())
            .collect();
        assert_eq!(answers.len(), 5, "{output}");
        assert!(messages[0].contains("longer than 1024 KiB"), "{messages:?}");
        assert!(!messages[1].contains("longer"), "{messages:?}");
        assert!(messages[2].contains("not UTF-8"), "{messages:?}");
        assert!(
            messages[3].contains("missing protocol version"),
            "{messages:?}"
        );
        assert!(
            !output.contains("xxx") && !output.contains("secret"),
            "{output}"
        );
    }

    #[test]
    fn recognises_crates_io_index_urls() {
        assert!(is_crates_io("sparse+https://index.crates.io/"));
        assert!(is_crates_io("sparse+https://index.crates.io"));
        assert!(is_crates_io("https://github.com/rust-lang/crates.io-index"));
        assert!(is_crates_io(
            "https://github.com/rust-lang/crates.io-index/"
        ));
        assert!(!is_crates_io("sparse+https://registry.example.com/index/"));
        assert!(!is_crates_io(""));
    }

    #[test]
    fn registry_env_var_matches_cargo_rules() {
        assert_eq!(
            registry_token_var("private-test"),
            "CARGO_REGISTRIES_PRIVATE_TEST_TOKEN"
        );
        assert_eq!(registry_token_var("corp"), "CARGO_REGISTRIES_CORP_TOKEN");
    }

    #[test]
    fn parses_plugin_args() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&s(&[])), Ok((None, None)));
        assert_eq!(
            parse_args(&s(&["crates-io/default/crates-io"])),
            Ok((None, Some("crates-io/default/crates-io".into())))
        );
        assert_eq!(
            parse_args(&s(&["--config", "/tmp/fob.toml", "crates-io"])),
            Ok((
                Some(PathBuf::from("/tmp/fob.toml")),
                Some("crates-io".into())
            ))
        );
        assert_eq!(
            parse_args(&s(&["--config=/tmp/fob.toml"])),
            Ok((Some(PathBuf::from("/tmp/fob.toml")), None))
        );
        assert!(parse_args(&s(&["--unknown"])).is_err());
        assert!(parse_args(&s(&["--config"])).is_err());
    }

    #[test]
    fn extracts_registry_token_in_precedence_order() {
        let creds = |pairs: &[(&str, &str)]| Credentials {
            env: pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<BTreeMap<_, _>>(),
            ..Default::default()
        };
        assert_eq!(
            extract_token(
                "p",
                &creds(&[("CARGO_REGISTRY_TOKEN", "cio_1")]),
                Some("crates-io")
            ),
            Ok("cio_1".into())
        );
        assert_eq!(
            extract_token(
                "p",
                &creds(&[
                    ("CARGO_REGISTRY_TOKEN", "cio_1"),
                    ("CARGO_REGISTRIES_MY_REG_TOKEN", "reg_1"),
                ]),
                Some("my-reg")
            ),
            Ok("reg_1".into())
        );
        // Single-secret custom integration works for any registry.
        assert_eq!(
            extract_token("p", &creds(&[("REGISTRY_TOKEN", "tok")]), Some("my-reg")),
            Ok("tok".into())
        );
        // Multi-variable profile without a Cargo token variable is refused.
        let err =
            extract_token("p", &creds(&[("A", "1"), ("B", "2")]), Some("my-reg")).unwrap_err();
        assert!(
            matches!(err, ErrResponse::Other { ref message, .. } if message.contains("CARGO_REGISTRIES_MY_REG_TOKEN"))
        );
    }

    #[test]
    fn wire_format_matches_cargo_protocol_v1() {
        let ok: Result<OkResponse, ErrResponse> = Ok(OkResponse::Get {
            token: "cio_tok".into(),
            cache: CacheControl::Session,
            operation_independent: true,
        });
        assert_eq!(
            response_json(&ok),
            json!({
                "Ok": {
                    "kind": "get",
                    "token": "cio_tok",
                    "cache": "session",
                    "operation_independent": true
                }
            })
        );
        let exp: Result<OkResponse, ErrResponse> = Ok(OkResponse::Get {
            token: "cio_tok".into(),
            cache: CacheControl::Expires {
                expiration: 1693928537,
            },
            operation_independent: true,
        });
        assert_eq!(
            response_json(&exp),
            json!({
                "Ok": {
                    "kind": "get",
                    "token": "cio_tok",
                    "cache": "expires",
                    "expiration": 1693928537,
                    "operation_independent": true
                }
            })
        );
        assert_eq!(
            response_json(&Err(ErrResponse::UrlNotSupported)),
            json!({ "Err": { "kind": "url-not-supported" } })
        );
        assert_eq!(
            response_json(&Err(ErrResponse::OperationNotSupported)),
            json!({ "Err": { "kind": "operation-not-supported" } })
        );
        assert_eq!(
            response_json(&Err(ErrResponse::NotFound)),
            json!({ "Err": { "kind": "not-found" } })
        );
    }
}
