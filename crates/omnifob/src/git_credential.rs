//! `fob git-credential`: git's credential helper protocol, answered for
//! github.com with the token of the account git names.
//!
//! git sends `key=value` lines and a blank line on stdin; the helper answers
//! the same way on stdout. A request omnifob has no account for gets no
//! answer, so git asks the next helper. One it holds accounts for but cannot
//! answer gets `quit=1`, so git stops rather than letting another helper act
//! as someone else; the reason goes to stderr, which git shows. Nothing is
//! prompted: git owns the terminal.
//!
//! The username git sends decides. Without one, the GitHub profile that
//! `fob exec` or `fob use` named does, as for gh, and then the only account
//! signed in.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::process::ExitCode;

use omnifob_core::providers::github::{self, GitChoice, UnreadableSignIn};
use omnifob_core::{Config, Integration};

use crate::App;

/// The attributes git sends that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) protocol: Option<String>,
    pub(crate) host: Option<String>,
    pub(crate) username: Option<String>,
    /// Whether git advertised `capability[]=authtype`, allowing `ephemeral=true`.
    pub(crate) authtype_capable: bool,
}

/// The longest attribute line read, without its line ending: far longer than
/// any URL, path or header git sends.
const MAX_LINE: usize = 64 << 10;

/// The most read of one request.
const MAX_REQUEST: usize = 1 << 20;

/// Reads git's attributes up to the first blank line or the end. Reads raw
/// bytes so non-UTF-8 lines (e.g. paths or passwords for unrelated hosts)
/// never abort the helper, matching `git-credential(1)`. A line longer than
/// [`MAX_LINE`] or a request longer than [`MAX_REQUEST`] is an error, which
/// names neither: git sends one request per run, so nothing follows it.
pub(crate) fn parse_request(mut input: impl BufRead) -> anyhow::Result<Request> {
    let mut attributes = BTreeMap::new();
    let mut authtype_capable = false;
    let mut raw = Vec::new();
    let mut total = 0;
    loop {
        raw.clear();
        let read = (&mut input)
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut raw)?;
        if read == 0 {
            break;
        }
        let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > MAX_LINE {
            anyhow::bail!(
                "git sent a credential attribute longer than {} KiB",
                MAX_LINE >> 10
            );
        }
        total += read;
        if total > MAX_REQUEST {
            anyhow::bail!(
                "git sent more than {} MiB of credential attributes",
                MAX_REQUEST >> 20
            );
        }
        while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            raw.pop();
        }
        if raw.is_empty() {
            break;
        }
        let Some(eq) = raw.iter().position(|&b| b == b'=') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&raw[..eq]) else {
            continue;
        };
        let value = &raw[eq + 1..];
        if key == "capability[]" {
            if value == b"authtype" {
                authtype_capable = true;
            }
            continue;
        }
        if !matches!(key, "protocol" | "host" | "username" | "url") {
            continue;
        }
        let Ok(value) = std::str::from_utf8(value) else {
            continue;
        };
        if value.is_empty() {
            // An empty value clears an earlier attribute of the same name.
            attributes.remove(key);
        } else {
            attributes.insert(key.to_string(), value.to_string());
        }
    }
    if let Some(url) = attributes.remove("url")
        && let Some((scheme, rest)) = url.split_once("://")
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (user, host) = match authority.rsplit_once('@') {
            Some((userinfo, host)) => (userinfo.split(':').next().unwrap_or_default(), host),
            None => ("", authority),
        };
        if !scheme.is_empty() {
            attributes
                .entry("protocol".to_string())
                .or_insert_with(|| scheme.to_string());
        }
        if !host.is_empty() {
            attributes
                .entry("host".to_string())
                .or_insert_with(|| host.to_string());
        }
        if !user.is_empty() {
            attributes
                .entry("username".to_string())
                .or_insert_with(|| user.to_string());
        }
    }
    Ok(Request {
        protocol: attributes.remove("protocol"),
        host: attributes.remove("host"),
        username: attributes.remove("username"),
        authtype_capable,
    })
}

/// What to tell git.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// Nothing: another helper may answer.
    Pass,
    /// The account's login, token, and optional expiry.
    Credential {
        integration: String,
        username: String,
        password: String,
        expires_at: Option<jiff::Timestamp>,
    },
    /// `quit=1`, with the reason for stderr.
    Refuse(String),
}

/// Whether `value` is safe to emit on a `key=value` line of git's credential
/// protocol (no newlines or NUL bytes that could inject attributes).
fn safe_protocol_value(value: &str) -> bool {
    !value.contains(['\n', '\r', '\0'])
}

/// Answers `get` for `request`. `agent` is true when a coding agent runs this.
#[cfg(test)]
pub(crate) async fn answer(
    config: &Config,
    request: &Request,
    agent: bool,
) -> anyhow::Result<Reply> {
    let (reply, _) = answer_with_warnings(config, request, None, agent).await?;
    Ok(reply)
}

/// Like [`answer`], also returning any GitHub integrations skipped because
/// their stored sign-in could not be read. `active` is the profile
/// `fob exec` or `fob use` named.
async fn answer_with_warnings(
    config: &Config,
    request: &Request,
    active: Option<&str>,
    agent: bool,
) -> anyhow::Result<(Reply, Vec<UnreadableSignIn>)> {
    let (Some(protocol), Some(host)) = (request.protocol.as_deref(), request.host.as_deref())
    else {
        return Ok((Reply::Pass, Vec::new()));
    };
    if !protocol.eq_ignore_ascii_case("https") || !github::serves_git_host(host) {
        return Ok((Reply::Pass, Vec::new()));
    }
    // Fail closed with `quit=1` on keychain/vault errors for github.com
    // requests so git never silently falls through to another helper.
    let username = request
        .username
        .as_deref()
        .or_else(|| active.and_then(|id| login_of(config, id)));
    let (choice, unreadable) = match github::choose_for_git_with_warnings(config, username) {
        Ok(pair) => pair,
        Err(e) => return Ok((Reply::Refuse(format!("{e:#}")), Vec::new())),
    };
    let (integration, login) = match choice {
        GitChoice::NotOurs => {
            if agent && config.agent.restricts() {
                let why = match request.username.as_deref() {
                    Some(username) => format!(
                        "GitHub account '{username}' is outside fob ([agent] restricts agents); ask the user to run the git command"
                    ),
                    None => "GitHub is outside fob ([agent] restricts agents); ask the user to run the git command".to_string(),
                };
                return Ok((Reply::Refuse(why), unreadable));
            }
            return Ok((Reply::Pass, unreadable));
        }
        GitChoice::Refuse(why) => return Ok((Reply::Refuse(why), unreadable)),
        GitChoice::Use { integration, login } => (integration, login),
    };
    let id = github::profile_id(&integration, &login);
    if agent && !config.agent.allows(&id) {
        return Ok((
            Reply::Refuse(format!(
                "{id} is not open to agents ([agent] profiles in the config); ask the user to run the git command"
            )),
            unreadable,
        ));
    }
    let Ok(Integration::GitHub(c)) = config.integration(&integration) else {
        unreachable!("choose_for_git picks GitHub integrations");
    };
    let reply = match github::git_credential(&integration, c).await {
        Ok((password, expires_at)) => {
            if !safe_protocol_value(&login) || !safe_protocol_value(&password) {
                Reply::Refuse(format!(
                    "stored GitHub credential for '{integration}' contains a newline or NUL byte"
                ))
            } else {
                Reply::Credential {
                    integration,
                    username: login,
                    password,
                    expires_at,
                }
            }
        }
        Err(e) => Reply::Refuse(format!("{e:#}")),
    };
    Ok((reply, unreadable))
}

/// The login of the GitHub profile `id`, if it is one of `config`'s.
fn login_of<'a>(config: &'a Config, id: &str) -> Option<&'a str> {
    config.integrations.iter().find_map(|(name, integration)| {
        let Integration::GitHub(c) = integration else {
            return None;
        };
        (github::profile_id(name, &c.username) == id).then_some(c.username.as_str())
    })
}

impl App {
    /// `fob git-credential <operation>`: only `get` answers; `store` and
    /// `erase` are read and ignored, since tokens come only from `fob login`
    /// and a refused request does not prove the token bad.
    pub(crate) async fn git_credential(&self, operation: &str) -> anyhow::Result<ExitCode> {
        let request = parse_request(std::io::stdin().lock())?;
        if operation != "get" {
            return Ok(ExitCode::SUCCESS);
        }
        let active = std::env::var("OMNIFOB_PROFILE").ok();
        let (reply, unreadable) = answer_with_warnings(
            &self.config,
            &request,
            active.as_deref(),
            crate::agent::active(),
        )
        .await?;
        for u in &unreadable {
            eprintln!(
                "fob: warning: skipping '{}': could not read its sign-in ({}); unlock the keychain or run `fob login {}`",
                u.integration, u.error, u.integration
            );
        }
        let mut out = std::io::stdout().lock();
        match reply {
            Reply::Pass => {}
            Reply::Credential {
                integration,
                username,
                password,
                expires_at,
            } => {
                let profile = omnifob_core::Profile::new(
                    &integration,
                    &username,
                    "github",
                    omnifob_core::Target::GitHub {
                        login: username.clone(),
                        orgs: Vec::new(),
                    },
                );
                // Tell downstream helpers not to persist fob's token (when git
                // understands `ephemeral`), and bound any helper that still
                // caches expiring tokens with `password_expiry_utc`.
                if request.authtype_capable {
                    writeln!(out, "capability[]=authtype")?;
                    writeln!(out, "ephemeral=true")?;
                }
                writeln!(out, "username={username}")?;
                writeln!(out, "password={password}")?;
                if let Some(at) = expires_at {
                    writeln!(out, "password_expiry_utc={}", at.as_second())?;
                }
                // Once git has the answer: a write that failed handed
                // nothing out.
                out.flush()?;
                crate::record_use(&profile.id);
                let event = omnifob_core::audit::Event::Handed;
                self.audit(&profile, event, "git-credential", expires_at, None);
            }
            Reply::Refuse(why) => {
                eprintln!("fob: {why}");
                writeln!(out, "quit=1")?;
            }
        }
        out.flush()?;
        Ok(ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_read_up_to_the_blank_line() {
        let input = "capability[]=authtype\nprotocol=https\nhost=github.com\nusername=octocat\nwwwauth[]=Basic realm=\"GitHub\"\n\nhost=ignored\n";
        assert_eq!(
            parse_request(input.as_bytes()).unwrap(),
            Request {
                protocol: Some("https".into()),
                host: Some("github.com".into()),
                username: Some("octocat".into()),
                authtype_capable: true,
            }
        );
        // Empty `username=` clears an earlier `username=...`.
        let cleared = "protocol=https\nhost=github.com\nusername=octocat\nusername=\n";
        assert_eq!(parse_request(cleared.as_bytes()).unwrap().username, None);
        // Non-UTF-8 bytes in unrelated lines do not break parsing.
        let mut non_utf8 =
            b"protocol=https\nhost=github.com:443\npath=\xff\xfe\nusername=octocat\n\n".to_vec();
        assert_eq!(
            parse_request(non_utf8.as_slice()).unwrap(),
            Request {
                protocol: Some("https".into()),
                host: Some("github.com:443".into()),
                username: Some("octocat".into()),
                authtype_capable: false,
            }
        );
        non_utf8.clear();
        // `url=` populates protocol, host, and username.
        let from_url = "url=https://octocat@github.com/octocat/repo.git\n\n";
        assert_eq!(
            parse_request(from_url.as_bytes()).unwrap(),
            Request {
                protocol: Some("https".into()),
                host: Some("github.com".into()),
                username: Some("octocat".into()),
                authtype_capable: false,
            }
        );
        assert_eq!(parse_request("".as_bytes()).unwrap(), Request::default());
    }

    #[test]
    fn requests_are_bounded_without_quoting_them() {
        let line = |len: usize| format!("path={}", "s".repeat(len - "path=".len()));
        // Up to the limit, with or without a newline or a carriage return.
        for tail in ["\n", "\r\n", ""] {
            let input = format!("protocol=https\nhost=github.com\n{}{tail}", line(MAX_LINE));
            let request = parse_request(input.as_bytes()).unwrap();
            assert_eq!(request.host.as_deref(), Some("github.com"), "{tail:?}");
        }
        // One byte more, with or without a newline, is refused.
        for tail in ["\n", ""] {
            let input = format!("host=github.com\n{}{tail}", line(MAX_LINE + 1));
            let e = parse_request(input.as_bytes()).unwrap_err().to_string();
            assert!(e.contains("64 KiB") && !e.contains("sss"), "{e}");
        }
        // Many lines, each allowed, add up to too much.
        let many = format!("{}\n", line(MAX_LINE)).repeat(MAX_REQUEST / MAX_LINE + 1);
        let e = parse_request(many.as_bytes()).unwrap_err().to_string();
        assert!(e.contains("1 MiB") && !e.contains("sss"), "{e}");
        // What follows the blank line is not read, however long.
        let after = format!("host=github.com\n\n{}", "x".repeat(4 * MAX_REQUEST));
        assert!(parse_request(after.as_bytes()).is_ok());
        // Invalid UTF-8 in a long unrelated value still passes.
        let mut bytes = b"host=github.com\npassword=".to_vec();
        bytes.extend(std::iter::repeat_n(0xff, MAX_LINE - "password=".len()));
        bytes.extend(b"\nusername=octocat\n");
        let request = parse_request(bytes.as_slice()).unwrap();
        assert_eq!(request.username.as_deref(), Some("octocat"));
    }

    #[test]
    fn protocol_values_reject_newlines_and_nul() {
        assert!(safe_protocol_value("gho_valid_token"));
        assert!(!safe_protocol_value("tok\nquit=1"));
        assert!(!safe_protocol_value("tok\r\n"));
        assert!(!safe_protocol_value("tok\0x"));
    }

    #[tokio::test]
    async fn other_hosts_and_protocols_pass_to_the_next_helper() {
        let config =
            Config::parse("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n")
                .unwrap();
        for (protocol, host) in [
            ("https", "gitlab.com"),
            ("http", "github.com"),
            ("https", "github.com.evil.example"),
        ] {
            let request = Request {
                protocol: Some(protocol.into()),
                host: Some(host.into()),
                username: Some("octocat".into()),
                authtype_capable: false,
            };
            assert_eq!(
                answer(&config, &request, false).await.unwrap(),
                Reply::Pass,
                "{protocol}://{host}"
            );
        }
        // Unrelated username does not touch a locked vault.
        let request = Request {
            protocol: Some("HTTPS".into()),
            host: Some("github.com:443".into()),
            username: Some("stranger".into()),
            authtype_capable: false,
        };
        assert_eq!(answer(&config, &request, false).await.unwrap(), Reply::Pass);
    }

    #[tokio::test]
    async fn agent_profiles_refuse_github_accounts_outside_fob() {
        let restricted = Config::parse(
            "[agent]\nprofiles = [\"gh/*/*\"]\n\n[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n",
        )
        .unwrap();
        let excluded = Config::parse(
            "[agent]\nexclude_profiles = [\"*/*/root\"]\n\n[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n",
        )
        .unwrap();
        let unrestricted =
            Config::parse("[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n")
                .unwrap();

        let github_other = Request {
            protocol: Some("https".into()),
            host: Some("github.com".into()),
            username: Some("stranger".into()),
            authtype_capable: false,
        };
        // Restricted agent (profiles or exclude_profiles) on github.com refuses
        // instead of falling through to another credential helper.
        for cfg in [&restricted, &excluded] {
            let Reply::Refuse(why) = answer(cfg, &github_other, true).await.unwrap() else {
                panic!("expected Reply::Refuse for unheld account under [agent] restriction");
            };
            assert!(why.contains("stranger"), "{why}");
            assert!(why.contains("[agent]"), "{why}");
        }

        // Without [agent] restrictions, or for a person, it still passes through.
        assert_eq!(
            answer(&unrestricted, &github_other, true).await.unwrap(),
            Reply::Pass
        );
        assert_eq!(
            answer(&restricted, &github_other, false).await.unwrap(),
            Reply::Pass
        );

        // Non-GitHub hosts still pass through even under a restricted agent.
        let gitlab = Request {
            protocol: Some("https".into()),
            host: Some("gitlab.com".into()),
            username: Some("stranger".into()),
            authtype_capable: false,
        };
        assert_eq!(
            answer(&restricted, &gitlab, true).await.unwrap(),
            Reply::Pass
        );
    }
}
