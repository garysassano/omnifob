//! `fob gh` and `fob shim gh`: gh run as the GitHub account for the
//! repository it acts on, with the guards of a hand-written gh wrapper.
//!
//! The account comes from, in order: a GitHub profile `fob exec` or
//! `fob use` named; the owner of a repository the command names (`-R`,
//! `GH_REPO`, a github.com URL, `gh repo clone owner/repo`, `gh api
//! repos/owner/...`), matched against each account's login and
//! organisations; the current repository, through the username git's
//! `includeIf` sets for it, as git itself chooses. Anything else is refused
//! with what to do, rather than guessing an account.
//!
//! gh never signs in or prints a token here: `gh auth` passes only for
//! `status` and help, without `--show-token`, and aliases are expanded
//! before that check. Ambient `GH_TOKEN` and `GITHUB_TOKEN`, and git
//! variables that would make another directory look like the repository,
//! are dropped. This is a guardrail against acting as the wrong account,
//! not a security boundary: the real gh is one path away.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, bail};
use omnifob_core::providers::github::{self, GitChoice};
use omnifob_core::{Code, Coded, Integration, Profile, Target};

use crate::App;

/// The line that marks a file as a fob shim, so the real gh is never one.
const SHIM_MARK: &str = "fob shim:";

/// Git variables that point git at another repository or configuration;
/// dropped before git is asked for the account and for gh itself, so both
/// act on the repository of the current directory.
const GIT_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_INDEX_FILE",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_PARAMETERS",
];

/// Why no account is chosen outside a repository when several are signed in.
const OUTSIDE: &str = "outside a repository, the command names none, and git names no account (credential.https://github.com.username); run gh in the repository it acts on, or pass -R OWNER/REPO";

/// The variables gh reads a token from, besides the one fob sets.
const TOKEN_VARS: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN"];

/// The index of the first argument that is not a flag: gh's global flags
/// (`--help`, `--version`) take no value, so it is the command.
fn command_index(args: &[String]) -> Option<usize> {
    args.iter().position(|a| !a.starts_with('-'))
}

/// `args` with an ordinary gh alias in the command's place replaced by its
/// expansion; `expansion` looks an alias up. Shell aliases (`!...`) run
/// commands no first word can police, and are left as they are.
pub(crate) fn expand_alias(
    args: &[String],
    expansion: impl FnOnce(&str) -> Option<String>,
) -> Vec<String> {
    let Some(at) = command_index(args) else {
        return args.to_vec();
    };
    // gh never lets an alias shadow a built-in command.
    if args[at] == "auth" {
        return args.to_vec();
    }
    let Some(expanded) = expansion(&args[at]) else {
        return args.to_vec();
    };
    let words: Vec<String> = expanded.split_whitespace().map(str::to_string).collect();
    if words.is_empty() || words[0].starts_with('!') {
        return args.to_vec();
    }
    let mut out = args[..at].to_vec();
    out.extend(words);
    out.extend_from_slice(&args[at + 1..]);
    out
}

/// Refuses what would sign gh in or out or print a token: `gh auth` other
/// than `status` and help, and `--show-token` (`-t`) in any spelling.
pub(crate) fn check_auth(args: &[String]) -> anyhow::Result<()> {
    let Some(at) = command_index(args) else {
        return Ok(());
    };
    if args[at] != "auth" {
        return Ok(());
    }
    // Subcommand flags take values (`gh auth --hostname x login`), so the
    // word after `auth` must itself be an allowed one.
    let rest = &args[at + 1..];
    match rest.first().map(String::as_str) {
        Some("status" | "help" | "--help" | "-h") => {}
        other => bail!(
            "only `gh auth status` and `gh auth help` run here, not `gh auth {}`: the account comes from fob (`fob login` signs in, `fob status` shows the accounts)",
            other.unwrap_or("<no subcommand>")
        ),
    }
    for arg in rest {
        let flag = arg.split('=').next().unwrap_or_default();
        let shows_token = if flag.starts_with("--") {
            flag == "--show-token"
        } else {
            // gh auth status's short flags are -a, -h and -t, so a cluster
            // with a t carries --show-token.
            flag.starts_with('-') && flag.contains('t')
        };
        if shows_token {
            bail!(
                "`gh auth status {arg}` would print the token; leave the flag out to see the account"
            );
        }
    }
    Ok(())
}

/// The owner in a repository named as gh takes it: `OWNER/REPO`,
/// `HOST/OWNER/REPO` or a URL. `None` for another host than github.com.
fn owner_of_repo(spec: &str) -> Option<String> {
    let (host, path) = match spec.split_once("://") {
        Some((_, rest)) => rest.split_once('/').unwrap_or((rest, "")),
        None => {
            let parts: Vec<&str> = spec.split('/').collect();
            match parts.as_slice() {
                [owner, repo] if !repo.is_empty() => ("github.com", *owner),
                [host, owner, repo] if !repo.is_empty() => (*host, *owner),
                _ => return None,
            }
        }
    };
    let host = host.rsplit('@').next().unwrap_or(host);
    if !host.eq_ignore_ascii_case("github.com") && !host.eq_ignore_ascii_case("www.github.com") {
        return None;
    }
    let owner = path.split('/').next().unwrap_or_default();
    omnifob_core::config::check_login(owner).ok()?;
    Some(owner.to_string())
}

/// The owner of the repository or organisation a gh command names, if it
/// names one: `-R`/`--repo`, `GH_REPO` (`gh_repo`), a github.com URL, the
/// repository of `gh repo clone|view|fork|...`, or the `repos/OWNER` or
/// `orgs/OWNER` path of `gh api`.
pub(crate) fn named_owner(args: &[String], gh_repo: Option<&str>) -> Option<String> {
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        let value = if arg == "-R" || arg == "--repo" {
            iter.peek().map(|v| v.as_str())
        } else {
            arg.strip_prefix("--repo=")
                .or_else(|| arg.strip_prefix("-R").filter(|v| !v.is_empty()))
        };
        if let Some(owner) = value.and_then(owner_of_repo) {
            return Some(owner);
        }
    }
    if let Some(owner) = gh_repo.and_then(owner_of_repo) {
        return Some(owner);
    }
    let positional: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    if let Some(owner) = positional
        .iter()
        .filter(|a| a.contains("://"))
        .find_map(|a| owner_of_repo(a))
    {
        return Some(owner);
    }
    match positional.as_slice() {
        [
            "repo",
            "clone" | "view" | "fork" | "edit" | "delete" | "archive" | "unarchive" | "sync",
            repo,
            ..,
        ] => owner_of_repo(repo),
        ["api", path, ..] => {
            let path = path.trim_start_matches('/');
            let mut parts = path.split('/');
            match (parts.next(), parts.next()) {
                (Some("repos" | "orgs"), Some(owner)) => {
                    let owner = owner.split('?').next().unwrap_or_default();
                    omnifob_core::config::check_login(owner)
                        .ok()
                        .map(|()| owner.to_string())
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// A signed-in GitHub account as the sync recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    pub(crate) profile: String,
    pub(crate) login: String,
    pub(crate) orgs: Vec<String>,
}

impl Account {
    fn owns(&self, owner: &str) -> bool {
        self.login.eq_ignore_ascii_case(owner)
            || self.orgs.iter().any(|o| o.eq_ignore_ascii_case(owner))
    }
}

/// Which account the current repository uses, as git would choose it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Here {
    /// The profile id of the account.
    Account(String),
    /// git names an account no `github` integration signs in as: another
    /// credential helper (Git Credential Manager, say) may hold it.
    Elsewhere(String),
    /// Why there is none, for the message.
    None(String),
}

/// The account a gh command runs as.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Picked {
    /// A fob profile, by id.
    Profile(String),
    /// An account fob does not hold, whose token git's other credential
    /// helpers are asked for, as a gh wrapper over Git Credential Manager
    /// did.
    Borrowed(String),
}

/// Picks the account for a gh command: the explicit profile, else the one
/// account that owns or belongs to `owner`, else the current repository's.
/// Several accounts for `owner` are narrowed to the current repository's.
pub(crate) fn pick(
    accounts: &[Account],
    explicit: Option<&str>,
    owner: Option<&str>,
    here: impl FnOnce() -> Here,
) -> anyhow::Result<Picked> {
    if let Some(id) = explicit
        && accounts.iter().any(|a| a.profile == id)
    {
        return Ok(Picked::Profile(id.to_string()));
    }
    let owning: Vec<&Account> = owner
        .map(|o| accounts.iter().filter(|a| a.owns(o)).collect())
        .unwrap_or_default();
    if let [one] = owning.as_slice() {
        return Ok(Picked::Profile(one.profile.clone()));
    }
    let here = here();
    if !owning.is_empty() {
        if let Here::Account(id) = &here
            && owning.iter().any(|a| &a.profile == id)
        {
            return Ok(Picked::Profile(id.clone()));
        }
        let ids: Vec<&str> = owning.iter().map(|a| a.profile.as_str()).collect();
        bail!(
            "several of your GitHub accounts belong to {}: {}; run gh in a repository of the one to use, or name it with `fob exec <profile> -- gh ...`",
            owner.unwrap_or_default(),
            ids.join(", ")
        );
    }
    match here {
        Here::Account(id) => Ok(Picked::Profile(id)),
        Here::Elsewhere(username) => Ok(Picked::Borrowed(username)),
        Here::None(why) => bail!("{why}"),
    }
}

/// The variable that makes `fob git-credential` pass every request on, so
/// that asking git for an account's credential reaches the helpers after
/// fob.
pub(crate) const PASS_VAR: &str = "OMNIFOB_GIT_CREDENTIAL_PASS";

/// The token git's other credential helpers hold for `username` on
/// github.com: `git credential fill` outside any repository (so no
/// repository's helpers answer), with fob's own helper passing, prompts
/// off (Git Credential Manager on WSL sees `GCM_INTERACTIVE` only through
/// `WSLENV`), and the answer refused unless it is for `username`.
fn borrowed_token(username: &str) -> anyhow::Result<String> {
    use std::io::Write;
    let wslenv = match std::env::var("WSLENV") {
        Ok(v) if !v.is_empty() => format!("{v}:GIT_TERMINAL_PROMPT/w:GCM_INTERACTIVE/w"),
        _ => "GIT_TERMINAL_PROMPT/w:GCM_INTERACTIVE/w".to_string(),
    };
    let mut child = git()
        .args(["-C", "/", "credential", "fill"])
        .env(PASS_VAR, "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .env("WSLENV", wslenv)
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("running git credential fill")?;
    child.stdin.take().context("git's stdin")?.write_all(
        format!("protocol=https\nhost=github.com\nusername={username}\n\n").as_bytes(),
    )?;
    let out = child.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .map(str::to_string)
    };
    match (field("username"), field("password")) {
        (Some(u), Some(token)) if u.eq_ignore_ascii_case(username) && !token.is_empty() => {
            Ok(token)
        }
        (Some(u), Some(_)) => bail!(
            "git's credential helpers answered for {u} when {username} was asked for; refusing to act as the wrong account"
        ),
        _ => bail!(
            "git names {username} here (credential.https://github.com.username), no github integration signs in as that account, and no other credential helper has its token; add one (`fob add github`), or sign {username} in to your credential helper"
        ),
    }
}

/// `git` with the variables that could point it elsewhere removed, run in
/// the current directory.
fn git() -> Command {
    let mut git = Command::new("git");
    for var in GIT_VARS {
        git.env_remove(var);
    }
    git.env_remove(omnifob_core::context::VAULT_PASSPHRASE_VAR);
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|n| n.starts_with("GIT_CONFIG_")) {
            git.env_remove(name);
        }
    }
    git.stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    git
}

fn git_output(args: &[&str]) -> Option<String> {
    let out = git().args(args).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

/// The real gh on `PATH`: the first `gh` that is not a fob shim.
fn real_gh() -> anyhow::Result<PathBuf> {
    let names: &[&str] = if cfg!(windows) { &["gh.exe"] } else { &["gh"] };
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() && !is_shim(&candidate) {
                return Ok(candidate);
            }
        }
    }
    bail!("gh is not installed, or only fob's shim is on PATH; install gh (`mise use -g gh`)")
}

/// Whether `file` is a shim `fob shim` wrote.
fn is_shim(file: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 256];
    let Ok(mut f) = std::fs::File::open(file) else {
        return false;
    };
    let n = f.read(&mut head).unwrap_or(0);
    String::from_utf8_lossy(&head[..n]).contains(SHIM_MARK)
}

/// The alias `name` stands for in gh's configuration, when it has one.
/// `gh alias list` costs a gh start-up, so it only runs when the config
/// file mentions the name.
fn alias_expansion(gh: &Path, name: &str) -> Option<String> {
    let dir = std::env::var_os("GH_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(|d| PathBuf::from(d).join("gh"))
                .or_else(|| std::env::home_dir().map(|h| h.join(".config").join("gh")))
        })?;
    let config = std::fs::read_to_string(dir.join("config.yml")).ok()?;
    if !config.contains(&format!("{name}:")) {
        return None;
    }
    let out = Command::new(gh)
        .args(["alias", "list"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let list = String::from_utf8_lossy(&out.stdout);
    let expansion = list
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))?
        .trim();
    let unquoted = expansion
        .strip_prefix('\'')
        .and_then(|e| e.strip_suffix('\''))
        .or_else(|| {
            expansion
                .strip_prefix('"')
                .and_then(|e| e.strip_suffix('"'))
        })
        .unwrap_or(expansion);
    Some(unquoted.to_string())
}

impl App {
    /// The signed-in GitHub accounts, from the last sync.
    fn github_accounts(&self) -> anyhow::Result<Vec<Account>> {
        let mut accounts = Vec::new();
        for profile in self.cache.all() {
            if let Target::GitHub { login, orgs } = &profile.target
                && github::is_signed_in(&profile.integration)?
            {
                accounts.push(Account {
                    profile: profile.id.clone(),
                    login: login.clone(),
                    orgs: orgs.clone(),
                });
            }
        }
        Ok(accounts)
    }

    /// The account gh uses here, as git chooses it for `git push`: the one
    /// git names in `credential.https://github.com.username`, from global
    /// config and its `includeIf` sections only, never a repository's own.
    /// Inside a tree an `includeIf` section names that tree's account;
    /// elsewhere, inside a repository or not, the global value applies,
    /// usually your own account. Without one, the only signed-in account.
    fn account_here(&self) -> anyhow::Result<Here> {
        let in_repo =
            git_output(&["rev-parse", "--is-inside-work-tree"]).as_deref() == Some("true");
        let username = git_output(&[
            "config",
            "--global",
            "--includes",
            "--get",
            "credential.https://github.com.username",
        ]);
        Ok(
            match github::choose_for_git(&self.config, username.as_deref())? {
                GitChoice::Use { integration, login } => {
                    Here::Account(github::profile_id(&integration, &login))
                }
                GitChoice::Refuse(_) if !in_repo && username.is_none() => {
                    Here::None(OUTSIDE.to_string())
                }
                GitChoice::Refuse(why) => Here::None(why),
                GitChoice::NotOurs => match (&username, in_repo) {
                    (Some(username), _) => Here::Elsewhere(username.clone()),
                    (None, true) => Here::None(
                        "no GitHub account is signed in; `fob add github`, then `fob login`"
                            .to_string(),
                    ),
                    (None, false) => Here::None(OUTSIDE.to_string()),
                },
            },
        )
    }

    /// `fob gh <args>`: runs the real gh with the token of the account for
    /// the repository the command acts on.
    pub(crate) async fn gh(&mut self, args: &[String]) -> anyhow::Result<ExitCode> {
        let gh = real_gh()?;
        let checked = expand_alias(args, |name| alias_expansion(&gh, name));
        check_auth(&checked)?;
        if TOKEN_VARS[..2]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
            && std::env::var_os("OMNIFOB_PROFILE").is_none()
        {
            eprintln!(
                "fob: ignoring GH_TOKEN/GITHUB_TOKEN from the environment; gh gets the token of this repository's account"
            );
        }
        let accounts = self.github_accounts()?;
        let explicit = std::env::var("OMNIFOB_PROFILE").ok();
        let owner = named_owner(&checked, std::env::var("GH_REPO").ok().as_deref());
        let mut here_error = None;
        let picked = pick(
            &accounts,
            explicit.as_deref(),
            owner.as_deref(),
            || match self.account_here() {
                Ok(here) => here,
                Err(e) => {
                    let why = format!("{e:#}");
                    here_error = Some(e);
                    Here::None(why)
                }
            },
        )?;
        if let Some(e) = here_error {
            tracing::debug!("finding this repository's account: {e:#}");
        }
        let (token, profile_id) = match picked {
            Picked::Profile(id) => {
                if crate::agent::active() && !self.config.agent.allows(&id) {
                    return Err(Coded::new(
                        Code::NotOpenToAgents,
                        format!("{id} is not open to agents; ask the user to run the gh command or to give agents access"),
                    )
                    .with("profile", id.as_str())
                    .into());
                }
                let profile = self.profile_by_id(&id)?;
                let Integration::GitHub(c) = self.config.integration(&profile.integration)? else {
                    bail!("{id} is not a GitHub account; run `fob sync`");
                };
                let creds = github::credentials(&profile.integration, c).await?;
                crate::record_use(&profile.id);
                self.audit(&profile, "env", creds.expires_at, None);
                tracing::debug!("gh runs as {id}");
                (creds.env["GH_TOKEN"].clone(), Some(id))
            }
            Picked::Borrowed(username) => {
                if crate::agent::active() && self.config.agent.profiles.is_some() {
                    return Err(Coded::new(
                        Code::NotOpenToAgents,
                        format!(
                            "GitHub account '{username}' is outside fob ([agent] profiles restricts agents); ask the user to run the gh command"
                        ),
                    )
                    .with("account", username.as_str())
                    .into());
                }
                tracing::debug!(
                    "gh runs as {username}, with a token from git's other credential helpers"
                );
                (borrowed_token(&username)?, None)
            }
        };
        let mut cmd = Command::new(&gh);
        cmd.args(args);
        for var in TOKEN_VARS.iter().chain(GIT_VARS) {
            cmd.env_remove(var);
        }
        cmd.env_remove(omnifob_core::context::VAULT_PASSPHRASE_VAR);
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(|n| n.starts_with("GIT_CONFIG_")) {
                cmd.env_remove(name);
            }
        }
        cmd.env("GH_TOKEN", token);
        match profile_id {
            Some(id) => cmd.env("OMNIFOB_PROFILE", id),
            None => cmd.env_remove("OMNIFOB_PROFILE"),
        };
        crate::exec::run_replacing(cmd, &gh.display().to_string())
    }

    /// The synced profile with id `id`.
    fn profile_by_id(&self, id: &str) -> anyhow::Result<Profile> {
        if let Some(p) = self.cache.all().find(|p| p.id == id) {
            return Ok(p.clone());
        }
        // Signed in but not synced yet: the account is still known.
        let (integration, _) = id.split_once('/').context("not a profile id")?;
        let Integration::GitHub(c) = self.config.integration(integration)? else {
            bail!("{id} is not a GitHub account");
        };
        let login = c.username.clone();
        Ok(Profile::new(
            integration,
            &login,
            "github",
            Target::GitHub {
                login: login.clone(),
                orgs: Vec::new(),
            },
        ))
    }

    /// `fob shim gh`: writes a `gh` into `dir` that runs `fob gh`.
    pub(crate) fn shim(&self, tool: &str, dir: Option<&Path>, force: bool) -> anyhow::Result<()> {
        if tool != "gh" {
            bail!("fob writes a shim for gh only");
        }
        let dir = match dir {
            Some(dir) => dir.to_path_buf(),
            None => std::env::home_dir()
                .context("no home directory; pass --dir")?
                .join(".local")
                .join("bin"),
        };
        let (name, text) = if cfg!(windows) {
            (
                "gh.cmd",
                format!(
                    "@rem {SHIM_MARK} gh runs as the GitHub account of the repository it acts on (fob help gh)\r\n@fob gh %*\r\n"
                ),
            )
        } else {
            (
                "gh",
                format!(
                    "#!/bin/sh\n# {SHIM_MARK} gh runs as the GitHub account of the repository it acts on (fob help gh)\nexec fob gh \"$@\"\n"
                ),
            )
        };
        let file = dir.join(name);
        if file.exists() && !is_shim(&file) && !force {
            bail!(
                "{} exists and is not fob's shim; move it away, or pass --force to replace it",
                file.display()
            );
        }
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(&file, text).with_context(|| format!("writing {}", file.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))?;
        }
        eprintln!("fob: wrote {}", file.display());
        let path = std::env::var_os("PATH").unwrap_or_default();
        let first = std::env::split_paths(&path).find(|d| d.join(name).is_file());
        if first.as_deref() != Some(dir.as_path()) {
            eprintln!(
                "fob: put {} before gh's own directory on PATH, or `gh` still runs the real one",
                dir.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn auth_runs_only_for_status_and_help() {
        for ok in [
            "pr list",
            "auth status",
            "auth status -a",
            "auth help",
            "auth --help",
            "--version",
            "",
            "api user",
        ] {
            assert!(check_auth(&args(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "auth login",
            "auth token",
            "auth",
            "auth --hostname github.com login",
            "auth switch",
            "auth refresh -s read:org",
            "auth logout",
        ] {
            let error = check_auth(&args(bad)).unwrap_err().to_string();
            assert!(error.contains("only `gh auth status`"), "{bad}: {error}");
        }
        for bad in [
            "auth status --show-token",
            "auth status -t",
            "auth status -at",
            "auth status --show-token=true",
            "auth status -t=true",
        ] {
            let error = check_auth(&args(bad)).unwrap_err().to_string();
            assert!(error.contains("would print the token"), "{bad}: {error}");
        }
        // A value with a t is not the flag.
        assert!(check_auth(&args("auth status --hostname=test.example")).is_ok());
    }

    #[test]
    fn aliases_are_checked_as_what_they_run() {
        let aliases = |name: &str| match name {
            "li" => Some("auth login".to_string()),
            "co" => Some("pr checkout".to_string()),
            "sh" => Some("!gh auth token".to_string()),
            _ => None,
        };
        let expanded = expand_alias(&args("li --web"), aliases);
        assert_eq!(expanded, args("auth login --web"));
        assert!(check_auth(&expanded).is_err());
        assert_eq!(
            expand_alias(&args("co 12"), aliases),
            args("pr checkout 12")
        );
        // Shell aliases and built-ins stay as they are.
        assert_eq!(expand_alias(&args("sh"), aliases), args("sh"));
        assert_eq!(
            expand_alias(&args("auth status"), |_| unreachable!()),
            args("auth status")
        );
    }

    #[test]
    fn the_repository_a_command_names_gives_the_owner() {
        let owner = |text: &str| named_owner(&args(text), None);
        assert_eq!(owner("pr list -R acme/web").as_deref(), Some("acme"));
        assert_eq!(owner("pr list --repo=acme/web").as_deref(), Some("acme"));
        assert_eq!(owner("pr list -Racme/web").as_deref(), Some("acme"));
        assert_eq!(
            owner("issue list --repo github.com/acme/web").as_deref(),
            Some("acme")
        );
        assert_eq!(
            owner("pr view https://github.com/Acme/web/pull/3").as_deref(),
            Some("Acme")
        );
        assert_eq!(owner("repo clone acme/web").as_deref(), Some("acme"));
        assert_eq!(owner("api repos/acme/web/pulls").as_deref(), Some("acme"));
        assert_eq!(owner("api /orgs/acme/teams").as_deref(), Some("acme"));
        // Nothing named, another host, or not a repository.
        for none in [
            "pr list",
            "api user",
            "repo list",
            "pr list -R ghe.example.com/acme/web",
            "pr view 12",
            "repo create acme/web",
        ] {
            assert_eq!(owner(none), None, "{none}");
        }
        assert_eq!(
            named_owner(&args("pr list"), Some("acme/web")).as_deref(),
            Some("acme")
        );
    }

    fn account(profile: &str, login: &str, orgs: &[&str]) -> Account {
        Account {
            profile: profile.into(),
            login: login.into(),
            orgs: orgs.iter().map(|o| o.to_string()).collect(),
        }
    }

    #[test]
    fn the_account_follows_the_repository_not_the_directory() {
        let accounts = [
            account("me/octocat/github", "octocat", &["oss-club"]),
            account(
                "silver/jdoe-silver/github",
                "jdoe-silver",
                &["silver", "oss-club"],
            ),
        ];
        let here_me = || Here::Account("me/octocat/github".into());
        // -R silver/x from a repository of the other account: silver's.
        assert_eq!(
            pick(&accounts, None, Some("silver"), here_me).unwrap(),
            Picked::Profile("silver/jdoe-silver/github".into())
        );
        assert_eq!(
            pick(&accounts, None, Some("OctoCat"), here_me).unwrap(),
            Picked::Profile("me/octocat/github".into())
        );
        // An owner both belong to: the current repository's, if it is one.
        assert_eq!(
            pick(&accounts, None, Some("oss-club"), here_me).unwrap(),
            Picked::Profile("me/octocat/github".into())
        );
        let error = pick(&accounts, None, Some("oss-club"), || {
            Here::None("outside".into())
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("several of your GitHub accounts belong to oss-club"),
            "{error}"
        );
        // An owner none belongs to (upstream), or none named: the repository's.
        assert_eq!(
            pick(&accounts, None, Some("rust-lang"), here_me).unwrap(),
            Picked::Profile("me/octocat/github".into())
        );
        assert_eq!(
            pick(&accounts, None, None, here_me).unwrap(),
            Picked::Profile("me/octocat/github".into())
        );
        let error = pick(&accounts, None, None, || {
            Here::None("run gh in a repository".into())
        })
        .unwrap_err()
        .to_string();
        assert_eq!(error, "run gh in a repository");
        // An account git names that fob does not hold: borrowed from git's
        // other credential helpers; an owner fob knows still wins.
        let elsewhere = || Here::Elsewhere("mona-client".into());
        assert_eq!(
            pick(&accounts, None, None, elsewhere).unwrap(),
            Picked::Borrowed("mona-client".into())
        );
        assert_eq!(
            pick(&accounts, None, Some("silver"), elsewhere).unwrap(),
            Picked::Profile("silver/jdoe-silver/github".into())
        );
        // An explicit profile wins, without asking git.
        assert_eq!(
            pick(
                &accounts,
                Some("silver/jdoe-silver/github"),
                Some("octocat"),
                || unreachable!()
            )
            .unwrap(),
            Picked::Profile("silver/jdoe-silver/github".into())
        );
        // One that is not a GitHub account is ignored.
        assert_eq!(
            pick(&accounts, Some("aws/dev/Admin"), None, here_me).unwrap(),
            Picked::Profile("me/octocat/github".into())
        );
    }
}
