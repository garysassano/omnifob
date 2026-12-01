//! `fob git-credential`: git's credential helper protocol, answered for
//! github.com with the token of the account git names.
//!
//! git sends `key=value` lines and a blank line on stdin; the helper answers
//! the same way on stdout. A request omnifob has no account for gets no
//! answer, so git asks the next helper. One it holds accounts for but cannot
//! answer gets `quit=1`, so git stops rather than letting another helper act
//! as someone else; the reason goes to stderr, which git shows. Nothing is
//! prompted: git owns the terminal.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use omnifob_core::providers::github::{self, GitChoice};
use omnifob_core::{Config, Integration};

use crate::App;

/// The attributes git sends that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) protocol: Option<String>,
    pub(crate) host: Option<String>,
    pub(crate) username: Option<String>,
}

/// Reads git's attributes up to the first blank line or the end.
pub(crate) fn parse_request(input: impl BufRead) -> anyhow::Result<Request> {
    let mut attributes = BTreeMap::new();
    for line in input.lines() {
        let line = line?;
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once('=')
            && !value.is_empty()
        {
            attributes.insert(key.to_string(), value.to_string());
        }
    }
    Ok(Request {
        protocol: attributes.remove("protocol"),
        host: attributes.remove("host"),
        username: attributes.remove("username"),
    })
}

/// What to tell git.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// Nothing: another helper may answer.
    Pass,
    /// The account's login and token.
    Credential {
        integration: String,
        username: String,
        password: String,
    },
    /// `quit=1`, with the reason for stderr.
    Refuse(String),
}

/// Answers `get` for `request`. `agent_allows` says whether a coding agent
/// may use a profile id, and is `None` when no agent runs this.
pub(crate) async fn answer(
    config: &Config,
    request: &Request,
    agent_allows: Option<&dyn Fn(&str) -> bool>,
) -> anyhow::Result<Reply> {
    let (Some("https"), Some(host)) = (request.protocol.as_deref(), request.host.as_deref()) else {
        return Ok(Reply::Pass);
    };
    if !github::serves_git_host(host) {
        return Ok(Reply::Pass);
    }
    let (integration, login) = match github::choose_for_git(config, request.username.as_deref())? {
        GitChoice::NotOurs => return Ok(Reply::Pass),
        GitChoice::Refuse(why) => return Ok(Reply::Refuse(why)),
        GitChoice::Use { integration, login } => (integration, login),
    };
    let id = github::profile_id(&integration, &login);
    if let Some(allows) = agent_allows
        && !allows(&id)
    {
        return Ok(Reply::Refuse(format!(
            "{id} is not open to agents ([agent] profiles in the config); ask the user to run the git command"
        )));
    }
    let Ok(Integration::GitHub(c)) = config.integration(&integration) else {
        unreachable!("choose_for_git picks GitHub integrations");
    };
    Ok(match github::git_token(&integration, c).await {
        Ok(password) => Reply::Credential {
            integration,
            username: login,
            password,
        },
        Err(e) => Reply::Refuse(format!("{e}")),
    })
}

impl App {
    /// `fob git-credential <operation>`: only `get` answers; `store` and
    /// `erase` are read and ignored, since tokens come only from `fob login`
    /// and a refused request does not prove the token bad.
    pub(crate) async fn git_credential(&self, operation: &str) -> anyhow::Result<ExitCode> {
        let request = parse_request(std::io::stdin().lock())?;
        // `fob gh` asking the helpers after this one for an account fob
        // does not hold.
        if operation != "get" || std::env::var_os(crate::gh::PASS_VAR).is_some() {
            return Ok(ExitCode::SUCCESS);
        }
        let allows = |id: &str| self.config.agent.allows(id);
        let agent_allows: Option<&dyn Fn(&str) -> bool> =
            crate::agent::active().then_some(&allows as &dyn Fn(&str) -> bool);
        let reply = answer(&self.config, &request, agent_allows).await?;
        let mut out = std::io::stdout().lock();
        match reply {
            Reply::Pass => {}
            Reply::Credential {
                integration,
                username,
                password,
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
                crate::record_use(&profile.id);
                self.audit(&profile, "git-credential", None, None);
                writeln!(out, "username={username}")?;
                writeln!(out, "password={password}")?;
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
        let input = "protocol=https\nhost=github.com\nusername=octocat\nwwwauth[]=Basic realm=\"GitHub\"\n\nhost=ignored\n";
        assert_eq!(
            parse_request(input.as_bytes()).unwrap(),
            Request {
                protocol: Some("https".into()),
                host: Some("github.com".into()),
                username: Some("octocat".into()),
            }
        );
        let empty_user = "protocol=https\nhost=github.com\nusername=\n";
        assert_eq!(parse_request(empty_user.as_bytes()).unwrap().username, None);
        assert_eq!(parse_request("".as_bytes()).unwrap(), Request::default());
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
            };
            assert_eq!(
                answer(&config, &request, None).await.unwrap(),
                Reply::Pass,
                "{protocol}://{host}"
            );
        }
    }
}
