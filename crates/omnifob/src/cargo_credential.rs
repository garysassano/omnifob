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
//!
//! A registry only ever gets the token exported for it, under the name Cargo
//! itself reads: `CARGO_REGISTRY_TOKEN` for crates.io and
//! `CARGO_REGISTRIES_<NAME>_TOKEN` for another. A provider in
//! `global-credential-providers` is asked for every registry, with the same
//! arguments, so a profile named there is no sign that its token is meant for
//! the registry that asks.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jiff::Timestamp;
use omnifob_core::profile::ProfileCache;
use omnifob_core::{Config, Integration, Profile, paths, providers};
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
                    .any(|(_, vars)| vars.iter().any(|v| v == CRATES_IO_VAR))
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

/// The variable among those a profile exports (`exported`) that holds the
/// token of the registry asking: its own by name, or crates.io's for
/// crates.io. A profile with a token for another registry only is not for
/// this one, so Cargo's next provider is asked; the reason goes to stderr.
fn token_var<'a>(
    profile_id: &str,
    exported: impl Iterator<Item = &'a str> + Clone,
    request: &Request,
) -> Result<String, ErrResponse> {
    let mut wanted = Vec::new();
    if let Some(name) = request.registry_name.as_deref()
        && name != "crates-io"
    {
        wanted.push(registry_token_var(name));
    }
    if is_crates_io(&request.index_url) {
        wanted.push(CRATES_IO_VAR.to_string());
    }
    if let Some(var) = wanted
        .iter()
        .find(|var| exported.clone().any(|e| e == *var))
    {
        return Ok(var.clone());
    }
    if wanted.is_empty() {
        return Err(ErrResponse::other(format!(
            "Cargo did not name this registry, so fob cannot tell which token of '{profile_id}' is for it; give it a name in [registries] and use that"
        )));
    }
    let wanted = wanted.join(" or ");
    let for_another = exported
        .clone()
        .any(|var| var == CRATES_IO_VAR || is_registry_token_var(var));
    if for_another {
        eprintln!(
            "fob: '{profile_id}' has a token for another registry, not for this one ({wanted})"
        );
        return Err(ErrResponse::UrlNotSupported);
    }
    Err(ErrResponse::other(format!(
        "profile '{profile_id}' does not export {wanted}; have its integration set that variable"
    )))
}

/// crates.io's token.
const CRATES_IO_VAR: &str = "CARGO_REGISTRY_TOKEN";

fn is_registry_token_var(var: &str) -> bool {
    var.starts_with("CARGO_REGISTRIES_") && var.ends_with("_TOKEN")
}

/// Answers one Cargo credential provider request. `active` is the profile
/// `fob exec` or `fob use` named, which settles which of several crates.io
/// profiles to use.
pub(crate) async fn handle_request(
    request: &Request,
    default_config: Option<&Path>,
    active: Option<&str>,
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
                .unwrap_or_else(|e| {
                    tracing::warn!("could not read the synced profiles: {e:#}");
                    ProfileCache::default()
                });
            select_profile(&config, &cache, &query, agent)?
        }
        None => {
            let profiles = crates_io_profiles(&config);
            let active = profiles.iter().find(|p| active == Some(p.id.as_str()));
            match (active, profiles.as_slice()) {
                (Some(active), _) => active.clone(),
                (None, []) => return Err(ErrResponse::NotFound),
                (None, [only]) => only.clone(),
                (None, several) => {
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
    // What a token integration exports is in the config: one without this
    // registry's token is told before its secret is read.
    if let Ok(Integration::Token(c)) = config.integration(&profile.integration) {
        let secrets = providers::token::secrets(c).map_err(|e| ErrResponse::from_anyhow(&e))?;
        let exported = secrets
            .iter()
            .flat_map(|(_, vars)| vars)
            .map(String::as_str);
        token_var(&profile.id, exported, request)?;
    }
    let ttl = config
        .agent
        .max_ttl
        .filter(|_| agent)
        .and_then(|max| providers::capped_ttl(&config, &profile, None, max));
    let creds = providers::credentials(&config, &profile, true, ttl)
        .await
        .map_err(|e| ErrResponse::from_anyhow(&anyhow::Error::from(e)))?;
    let var = token_var(&profile.id, creds.env.keys().map(String::as_str), request)?;
    let token = creds.env[&var].clone();
    crate::record_use(&profile.id);
    crate::exec::audit(
        &config,
        crate::exec::Audited {
            command: "cargo-credential",
            profile: &profile,
            event: omnifob_core::audit::Event::Handed,
            via: "cargo-credential",
            expires_at: creds.expires_at,
            token_id: creds.token_id.as_deref(),
        },
    );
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
    active: Option<&str>,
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
                    Ok(request) => handle_request(&request, default_config, active, agent).await,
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
    let active = std::env::var("OMNIFOB_PROFILE").ok();
    serve(
        stdin,
        stdout,
        default_config,
        active.as_deref(),
        crate::agent::active(),
    )
    .await?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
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
        serve(input.as_slice(), &mut output, None, None, false)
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

    /// What a registry gets from a profile, by the variables it exports.
    #[test]
    fn a_registry_gets_only_the_token_exported_for_it() {
        const CRATES_IO: &str = "sparse+https://index.crates.io/";
        const PRIVATE: &str = "sparse+https://registry.example.com/index/";
        let both = ["CARGO_REGISTRY_TOKEN", "CARGO_REGISTRIES_MY_REG_TOKEN"];
        let not_this = Err("");
        /// The index URL, the registry's name, what is exported, and the
        /// variable chosen or what the error says.
        type Case<'a> = (
            &'a str,
            Option<&'a str>,
            &'a [&'a str],
            Result<&'a str, &'a str>,
        );
        let cases: &[Case] = &[
            (CRATES_IO, None, &both, Ok("CARGO_REGISTRY_TOKEN")),
            (
                CRATES_IO,
                Some("crates-io"),
                &both,
                Ok("CARGO_REGISTRY_TOKEN"),
            ),
            (
                PRIVATE,
                Some("my-reg"),
                &both,
                Ok("CARGO_REGISTRIES_MY_REG_TOKEN"),
            ),
            // Cargo reads one variable for both names, and so does fob.
            (
                PRIVATE,
                Some("my_reg"),
                &both,
                Ok("CARGO_REGISTRIES_MY_REG_TOKEN"),
            ),
            // crates.io's token is not another registry's, nor the reverse,
            // nor one private registry's another's.
            (PRIVATE, Some("my-reg"), &both[..1], not_this),
            (PRIVATE, Some("other"), &both, not_this),
            (CRATES_IO, None, &both[1..], not_this),
            // A registry that only takes crates.io's name is not crates.io.
            (PRIVATE, Some("crates-io"), &both, Err("did not name")),
            (PRIVATE, None, &both, Err("did not name")),
            // One value alone says nothing about what it is for.
            (
                PRIVATE,
                Some("my-reg"),
                &["NPM_TOKEN"],
                Err("CARGO_REGISTRIES_MY_REG_TOKEN"),
            ),
            (CRATES_IO, None, &["NPM_TOKEN"], Err("CARGO_REGISTRY_TOKEN")),
            (CRATES_IO, None, &[], Err("CARGO_REGISTRY_TOKEN")),
        ];
        for (index_url, name, exported, expected) in cases {
            let request = Request {
                v: 1,
                index_url: index_url.to_string(),
                registry_name: name.map(str::to_string),
                kind: "get".into(),
                args: Vec::new(),
            };
            let got = token_var("p", exported.iter().copied(), &request);
            let case = format!("{index_url} {name:?} {exported:?}: {got:?}");
            match (&got, expected) {
                (Ok(var), Ok(expected)) => assert_eq!(var, expected, "{case}"),
                (Err(ErrResponse::UrlNotSupported), Err("")) => {}
                (Err(ErrResponse::Other { message, .. }), Err(says)) => {
                    assert!(!says.is_empty() && message.contains(says), "{case}");
                }
                _ => panic!("{case}, not {expected:?}"),
            }
        }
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
