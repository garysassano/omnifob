//! `fob gh` and `fob shim gh`: gh run as the GitHub account for the
//! repository it acts on, with the guards of a hand-written gh wrapper.
//!
//! The account comes from, in order: a GitHub profile `fob exec` or
//! `fob use` named; the owner of a repository or account the command names
//! (`-R`, `GH_REPO`, `--resource`, a github.com URL, `--owner`, `--org`,
//! `gh repo clone|create|list|...`, `gh api (repos|orgs|users)/owner/...`),
//! matched against each account's login and organisations; the current
//! repository, through the username git's `includeIf` sets for it, as git
//! itself chooses. Anything else is refused with what to do, rather than
//! guessing an account.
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
use omnifob_core::process::{self, Limits};
use omnifob_core::providers::github::{self, GitChoice, UnreadableSignIn};
use omnifob_core::{Code, Coded, Integration, Profile, Target};

use crate::App;

/// The line that marks a file as a fob shim, so the real gh is never one.
const SHIM_MARK: &str = "fob shim:";

/// Tracks `fob gh` nesting depth so a misconfigured wrapper cannot loop
/// forever and legitimate nested `gh` calls (aliases, extensions) do not print
/// a spurious `GH_TOKEN` warning.
const SHIM_DEPTH_VAR: &str = "OMNIFOB_GH_SHIM";
const MAX_SHIM_DEPTH: u32 = 8;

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

/// Splits a gh alias expansion into words, respecting single quotes, double
/// quotes and backslash escapes outside single quotes.
fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(next);
                        } else {
                            current.push('\\');
                            current.push(next);
                        }
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_word = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                        in_word = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                }
                _ => {
                    current.push(c);
                    in_word = true;
                }
            },
            Some(_) => unreachable!(),
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// Substitutes gh alias placeholders (`$1`..`$9`) inside `words` using
/// `extra`, returning the expanded words and the count of extra args consumed.
fn substitute_alias_placeholders(words: Vec<String>, extra: &[String]) -> (Vec<String>, usize) {
    let mut max_used = 0usize;
    let replaced = words
        .into_iter()
        .map(|word| {
            let mut out = String::with_capacity(word.len());
            let mut chars = word.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '$'
                    && let Some(&d) = chars.peek()
                    && ('1'..='9').contains(&d)
                {
                    chars.next();
                    let idx = (d as usize) - ('1' as usize);
                    max_used = max_used.max(idx + 1);
                    if let Some(val) = extra.get(idx) {
                        out.push_str(val);
                    }
                } else {
                    out.push(c);
                }
            }
            out
        })
        .collect();
    (replaced, max_used.min(extra.len()))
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
    if expanded.trim_start().starts_with('!') {
        return args.to_vec();
    }
    let words = split_shell_words(&expanded);
    if words.is_empty() || words[0].starts_with('!') {
        return args.to_vec();
    }
    let extra = &args[at + 1..];
    let (words, consumed) = substitute_alias_placeholders(words, extra);
    let mut out = args[..at].to_vec();
    out.extend(words);
    out.extend_from_slice(&extra[consumed..]);
    out
}

/// Whether `args` is a local command (`gh`, `--version`, `--help`, `help`,
/// `version`, `completion`, or `<cmd> --help`) that never talks to GitHub.
pub(crate) fn is_local_command(args: &[String]) -> bool {
    if args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--help")
    {
        return true;
    }
    let Some(at) = command_index(args) else {
        return true;
    };
    match args[at].as_str() {
        "help" | "version" | "completion" => true,
        "auth" => matches!(
            args.get(at + 1).map(String::as_str),
            Some("help" | "--help" | "-h")
        ),
        _ => args.get(at + 1).map(String::as_str) == Some("-h"),
    }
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
    let mut iter = rest.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--hostname" {
            let _ = iter.next();
            continue;
        }
        let flag = arg.split('=').next().unwrap_or_default();
        let shows_token = if flag.starts_with("--") {
            flag == "--show-token"
        } else if let Some(shorts) = flag.strip_prefix('-') {
            let mut saw_t = false;
            let mut chars = shorts.chars();
            while let Some(c) = chars.next() {
                if c == 't' {
                    saw_t = true;
                    break;
                }
                if c == 'h' {
                    // `-h` takes a hostname: anything left in this word is the
                    // hostname (`-hgithub.com`), otherwise the next word is.
                    if chars.next().is_none() && !arg.contains('=') {
                        let _ = iter.next();
                    }
                    break;
                }
            }
            saw_t
        } else {
            false
        };
        if shows_token {
            bail!(
                "`gh auth status {arg}` would print the token; leave the flag out to see the account"
            );
        }
    }
    Ok(())
}

/// Whether `host` is github.com (ignoring case, optional `www.` and `:port`).
fn is_github_dot_com(host: &str) -> bool {
    let host = host.split(':').next().unwrap_or(host);
    host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com")
}

/// Parses a standalone URL (`https://...`, `http://...`, `ssh://...`,
/// `git://...`) or SCP-style SSH repository (`git@host:owner/repo.git`) into
/// `(host, owner)`. Prose containing `://` is rejected.
fn parse_url_spec(spec: &str) -> Option<(String, Option<String>)> {
    let lower = spec.to_ascii_lowercase();
    for scheme in ["https://", "http://", "ssh://", "git://"] {
        if lower.starts_with(scheme) {
            let rest = &spec[scheme.len()..];
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let host_port = authority.rsplit('@').next().unwrap_or(authority);
            let host = host_port.split(':').next().unwrap_or(host_port);
            if host.is_empty() || host.chars().any(char::is_whitespace) {
                return None;
            }
            if host.eq_ignore_ascii_case("api.github.com") {
                let mut parts = path.trim_start_matches('/').split('/');
                let owner = match (parts.next(), parts.next()) {
                    (Some("repos" | "orgs" | "users"), Some(owner)) => {
                        let owner = owner.split(['?', '#']).next().unwrap_or_default();
                        omnifob_core::config::check_login(owner)
                            .ok()
                            .map(|()| owner.to_string())
                    }
                    _ => None,
                };
                return Some(("github.com".to_string(), owner));
            }
            let owner = path
                .split('/')
                .next()
                .unwrap_or_default()
                .split(['?', '#'])
                .next()
                .unwrap_or_default();
            let owner = omnifob_core::config::check_login(owner)
                .ok()
                .map(|()| owner.to_string());
            return Some((host.to_string(), owner));
        }
    }
    // SCP-style SSH URL: `git@github.com:owner/repo.git`
    if let Some((user_host, path)) = spec.split_once(':')
        && user_host.contains('@')
        && !user_host.contains('/')
        && !user_host.chars().any(char::is_whitespace)
        && path.contains('/')
    {
        let host = user_host.rsplit('@').next().unwrap_or_default();
        if host.is_empty() {
            return None;
        }
        let owner = path
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or_default();
        let owner = omnifob_core::config::check_login(owner)
            .ok()
            .map(|()| owner.to_string());
        return Some((host.to_string(), owner));
    }
    None
}

/// Parses a repository argument (`OWNER/REPO`, `HOST/OWNER/REPO`, URL, or SCP
/// SSH spec) into `(explicit_host, owner)`.
fn parse_repo_spec(spec: &str) -> Option<(Option<String>, Option<String>)> {
    if let Some((host, owner)) = parse_url_spec(spec) {
        return Some((Some(host), owner));
    }
    let parts: Vec<&str> = spec.split('/').collect();
    match parts.as_slice() {
        [owner, repo] if !repo.is_empty() => {
            omnifob_core::config::check_login(owner).ok()?;
            Some((None, Some((*owner).to_string())))
        }
        [host, owner, repo] if !host.is_empty() && !repo.is_empty() => {
            let owner = omnifob_core::config::check_login(owner)
                .ok()
                .map(|()| (*owner).to_string());
            Some((Some((*host).to_string()), owner))
        }
        _ => None,
    }
}

/// Which GitHub host and (for github.com) repository or account owners a `gh`
/// command targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetHost {
    /// A github.com command naming one or more owners or organisations.
    GitHubOwners(Vec<String>),
    /// A github.com command naming no owner.
    GitHub,
    /// A non-github.com GitHub Enterprise host.
    Enterprise(String),
}

/// Long flags across `gh` subcommands that consume the following argument when
/// written without `=`.
fn takes_value_long(flag: &str) -> bool {
    matches!(
        flag,
        "--repo"
            | "--hostname"
            | "--jq"
            | "--template"
            | "--json"
            | "--method"
            | "--header"
            | "--field"
            | "--raw-field"
            | "--input"
            | "--cache"
            | "--preview"
            | "--body"
            | "--body-file"
            | "--title"
            | "--base"
            | "--head"
            | "--label"
            | "--assignee"
            | "--reviewer"
            | "--milestone"
            | "--project"
            | "--state"
            | "--limit"
            | "--author"
            | "--search"
            | "--app"
            | "--org"
            | "--owner"
            | "--visibility"
            | "--description"
            | "--homepage"
            | "--license"
            | "--gitignore"
            | "--source"
            | "--team"
            | "--remote"
            | "--remote-name"
            | "--branch"
            | "--workflow"
            | "--event"
            | "--status"
            | "--commit"
            | "--user"
            | "--comment"
            | "--reason"
            | "--format"
            | "--output"
            | "--dir"
            | "--pattern"
            | "--target"
            | "--notes"
            | "--notes-file"
            | "--discussion-category"
            | "--tag"
            | "--file"
            | "--filename"
            | "--desc"
            | "--env"
            | "--type"
            | "--sort"
            | "--order"
            | "--match"
            | "--language"
            | "--topic"
            | "--updated"
            | "--created"
            | "--merged"
            | "--closed"
            | "--add-label"
            | "--remove-label"
            | "--add-assignee"
            | "--remove-assignee"
            | "--add-reviewer"
            | "--remove-reviewer"
            | "--add-project"
            | "--remove-project"
            | "--merge-method"
            | "--resource"
            | "--url"
            | "--count"
            | "--subscription"
            | "--timeout"
            | "--fork-name"
            | "--ref"
    )
}

/// Short flags that consume the following argument when written standalone
/// (never overlapping with bool flags like `-w`, `-i`, `-d`, `-s`, `-p`, `-c`).
fn takes_value_short(flag: &str, is_auth: bool) -> bool {
    if is_auth && flag == "-h" {
        return true;
    }
    matches!(
        flag,
        "-R" | "-X"
            | "-H"
            | "-f"
            | "-F"
            | "-q"
            | "-t"
            | "-b"
            | "-B"
            | "-L"
            | "-A"
            | "-S"
            | "-m"
            | "-l"
            | "-r"
    )
}

/// Normalises raw `--owner` / `--org` / `-o` flag values into distinct valid
/// GitHub logins (case-insensitively, preserving first-seen order).
///
/// `--owner` accepts comma-separated lists (as in `gh search`), so `split_commas`
/// splits on `,`. If any value is `@me`, returns empty so the current
/// directory's account is not overridden.
fn parse_owner_flags(flags: &[(&str, bool)]) -> Vec<String> {
    let mut owners: Vec<String> = Vec::new();
    for &(raw, split_commas) in flags {
        let items: Vec<&str> = if split_commas {
            raw.split(',').collect()
        } else {
            vec![raw]
        };
        for item in items {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if item.eq_ignore_ascii_case("@me") {
                return Vec::new();
            }
            if omnifob_core::config::check_login(item).is_ok()
                && !owners.iter().any(|o| o.eq_ignore_ascii_case(item))
            {
                owners.push(item.to_string());
            }
        }
    }
    owners
}

/// Resolves which host and (for github.com) owners a `gh` command targets,
/// inspecting `-R`/`--repo`, `--hostname`, `GH_REPO`, `GH_HOST`, `--resource`,
/// `--owner`/`--org` (and `-o` on commands where it means org or owner),
/// standalone URL arguments, `gh repo <subcmd>`, and `gh api` paths.
pub(crate) fn resolve_target(
    args: &[String],
    gh_repo: Option<&str>,
    gh_host: Option<&str>,
) -> TargetHost {
    let default_enterprise = gh_host
        .map(str::trim)
        .filter(|h| !h.is_empty() && !is_github_dot_com(h))
        .map(str::to_string);
    let cmd = command_index(args).map(|i| args[i].as_str());
    let is_auth = cmd == Some("auth");
    let short_o_is_org = matches!(
        cmd,
        Some("codespace" | "attestation" | "ruleset" | "rs" | "secret" | "status" | "variable")
    );
    let mut repo_flag: Option<&str> = None;
    let mut host_flag: Option<&str> = None;
    let mut resource_flag: Option<&str> = None;
    let mut owner_flags: Vec<(&str, bool)> = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            positional.push(arg);
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if arg == "-R" || arg == "--repo" {
            if let Some(v) = args.get(i + 1) {
                repo_flag = Some(v.as_str());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(v) = arg
            .strip_prefix("--repo=")
            .or_else(|| arg.strip_prefix("-R").filter(|v| !v.is_empty()))
        {
            repo_flag = Some(v);
            i += 1;
            continue;
        }
        if arg == "--hostname" || (is_auth && arg == "-h") {
            if let Some(v) = args.get(i + 1) {
                host_flag = Some(v.as_str());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--hostname=").or_else(|| {
            if is_auth {
                arg.strip_prefix("-h").filter(|v| !v.is_empty())
            } else {
                None
            }
        }) {
            host_flag = Some(v);
            i += 1;
            continue;
        }
        if arg == "--resource" {
            if let Some(v) = args.get(i + 1) {
                resource_flag = Some(v.as_str());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--resource=") {
            resource_flag = Some(v);
            i += 1;
            continue;
        }
        if arg == "--owner" || arg == "--org" {
            if let Some(v) = args.get(i + 1) {
                owner_flags.push((v.as_str(), arg == "--owner"));
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--owner=") {
            owner_flags.push((v, true));
            i += 1;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--org=") {
            owner_flags.push((v, false));
            i += 1;
            continue;
        }
        if short_o_is_org && arg == "-o" {
            if let Some(v) = args.get(i + 1) {
                owner_flags.push((v.as_str(), false));
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if short_o_is_org && let Some(v) = arg.strip_prefix("-o").filter(|v| !v.is_empty()) {
            owner_flags.push((v.strip_prefix('=').unwrap_or(v), false));
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && takes_value_long(arg) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if takes_value_short(arg, is_auth) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        positional.push(arg);
        i += 1;
    }

    if let Some(host) = host_flag.filter(|h| !h.is_empty())
        && !is_github_dot_com(host)
    {
        return TargetHost::Enterprise(host.to_string());
    }

    let flag_owners = parse_owner_flags(&owner_flags);

    // Explicit `-R`/`--repo` takes precedence over `GH_REPO` (even when it
    // targets a non-github.com host). When `--repo` carries only a repository
    // name without an owner (as in `gh project link --owner OWNER --repo REPO`),
    // fall through to `--owner` rather than ignoring it.
    if let Some(spec) = repo_flag {
        if let Some((explicit_host, owner)) = parse_repo_spec(spec) {
            if let Some(host) = explicit_host {
                if !is_github_dot_com(&host) {
                    return TargetHost::Enterprise(host);
                }
                return owner.map_or(TargetHost::GitHub, |o| TargetHost::GitHubOwners(vec![o]));
            }
            if let Some(host) = default_enterprise {
                return TargetHost::Enterprise(host);
            }
            return owner.map_or(TargetHost::GitHub, |o| TargetHost::GitHubOwners(vec![o]));
        }
        if let Some(host) = default_enterprise {
            return TargetHost::Enterprise(host);
        }
        if !flag_owners.is_empty() {
            return TargetHost::GitHubOwners(flag_owners);
        }
        return TargetHost::GitHub;
    }

    if let Some(spec) = gh_repo
        && let Some((explicit_host, owner)) = parse_repo_spec(spec)
    {
        if let Some(host) = explicit_host {
            if !is_github_dot_com(&host) {
                return TargetHost::Enterprise(host);
            }
            return owner.map_or(TargetHost::GitHub, |o| TargetHost::GitHubOwners(vec![o]));
        }
        if let Some(host) = default_enterprise {
            return TargetHost::Enterprise(host);
        }
        return owner.map_or(TargetHost::GitHub, |o| TargetHost::GitHubOwners(vec![o]));
    }

    // Explicit `--resource` URL (e.g., `gh event listen --resource <url>`).
    if let Some(spec) = resource_flag
        && let Some((host, owner)) = parse_url_spec(spec)
    {
        if !is_github_dot_com(&host) {
            return TargetHost::Enterprise(host);
        }
        if let Some(owner) = owner {
            return TargetHost::GitHubOwners(vec![owner]);
        }
    }

    // Standalone URLs or SCP SSH URLs in positional arguments. When an
    // explicit `--org`/`--owner` is also passed (e.g., `gh repo fork <url>
    // --org my-org`), prefer the destination org/owner on github.com.
    for arg in &positional {
        if let Some((host, owner)) = parse_url_spec(arg) {
            if !is_github_dot_com(&host) {
                return TargetHost::Enterprise(host);
            }
            if !flag_owners.is_empty() {
                return TargetHost::GitHubOwners(flag_owners);
            }
            if let Some(owner) = owner {
                return TargetHost::GitHubOwners(vec![owner]);
            }
        }
    }

    if let Some(host) = default_enterprise {
        return TargetHost::Enterprise(host);
    }

    if !flag_owners.is_empty() {
        return TargetHost::GitHubOwners(flag_owners);
    }

    match positional.as_slice() {
        [
            "repo",
            "create" | "new" | "clone" | "view" | "fork" | "edit" | "delete" | "archive"
            | "unarchive" | "sync",
            repo,
            ..,
        ] => match parse_repo_spec(repo) {
            Some((Some(host), _)) if !is_github_dot_com(&host) => TargetHost::Enterprise(host),
            Some((_, Some(owner))) => TargetHost::GitHubOwners(vec![owner]),
            _ => TargetHost::GitHub,
        },
        ["repo", "list" | "ls", owner, ..] => {
            if omnifob_core::config::check_login(owner).is_ok() {
                TargetHost::GitHubOwners(vec![(*owner).to_string()])
            } else {
                TargetHost::GitHub
            }
        }
        ["api", path, ..] => {
            let path = path.trim_start_matches('/');
            let mut parts = path.split('/');
            match (parts.next(), parts.next()) {
                (Some("repos" | "orgs" | "users"), Some(owner)) => {
                    let owner = owner.split(['?', '#']).next().unwrap_or_default();
                    if omnifob_core::config::check_login(owner).is_ok() {
                        TargetHost::GitHubOwners(vec![owner.to_string()])
                    } else {
                        TargetHost::GitHub
                    }
                }
                _ => TargetHost::GitHub,
            }
        }
        _ => TargetHost::GitHub,
    }
}

/// The single owner a gh command names on github.com, if it names exactly one.
#[cfg(test)]
pub(crate) fn named_owner(args: &[String], gh_repo: Option<&str>) -> Option<String> {
    match resolve_target(args, gh_repo, None) {
        TargetHost::GitHubOwners(mut owners) if owners.len() == 1 => owners.pop(),
        TargetHost::GitHubOwners(_) | TargetHost::GitHub | TargetHost::Enterprise(_) => None,
    }
}

/// All owners a gh command names on github.com.
#[cfg(test)]
pub(crate) fn named_owners(args: &[String], gh_repo: Option<&str>) -> Vec<String> {
    match resolve_target(args, gh_repo, None) {
        TargetHost::GitHubOwners(owners) => owners,
        TargetHost::GitHub | TargetHost::Enterprise(_) => Vec::new(),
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
    /// Why there is none, for the message.
    None(String),
}

/// A cached GitHub account whose stored sign-in could not be loaded.
#[derive(Debug, Clone)]
pub(crate) struct FailedAccount {
    pub(crate) account: Account,
    pub(crate) integration: String,
    pub(crate) error: String,
}

/// Picks the account for a gh command: the explicit profile, else the one
/// account that owns or belongs to any named owner in `owners`, else the
/// current repository's. Several accounts matching `owners` are narrowed to
/// the current repository's.
///
/// Accounts whose sign-in failed to load are skipped when another account
/// handles the command, and fail with cause and fix only when the failed
/// account is the one named or matched.
pub(crate) fn pick(
    accounts: &[Account],
    failed: &[FailedAccount],
    explicit: Option<&str>,
    owners: &[String],
    here: impl FnOnce() -> Here,
) -> anyhow::Result<String> {
    if let Some(id) = explicit {
        if accounts.iter().any(|a| a.profile == id) {
            return Ok(id.to_string());
        }
        if let Some(bad) = failed.iter().find(|f| f.account.profile == id) {
            bail!(
                "could not read the sign-in of '{}': {}; unlock the keychain or run `fob login {}`",
                bad.integration,
                bad.error,
                bad.integration
            );
        }
    }
    let owning: Vec<&Account> = if owners.is_empty() {
        Vec::new()
    } else {
        accounts
            .iter()
            .filter(|a| owners.iter().any(|o| a.owns(o)))
            .collect()
    };
    if let [one] = owning.as_slice() {
        return Ok(one.profile.clone());
    }
    if owning.is_empty() && !owners.is_empty() {
        let failed_owning: Vec<&FailedAccount> = failed
            .iter()
            .filter(|f| owners.iter().any(|o| f.account.owns(o)))
            .collect();
        if !failed_owning.is_empty() {
            let details: Vec<String> = failed_owning
                .iter()
                .map(|f| {
                    let matched = owners
                        .iter()
                        .find(|o| f.account.owns(o))
                        .map(String::as_str)
                        .unwrap_or_default();
                    format!(
                        "could not read the sign-in of '{}' (for {matched}): {}; unlock the keychain or run `fob login {}`",
                        f.integration, f.error, f.integration
                    )
                })
                .collect();
            bail!("{}", details.join("; "));
        }
    }
    let here = here();
    if !owning.is_empty() {
        if let Here::Account(id) = &here
            && owning.iter().any(|a| &a.profile == id)
        {
            return Ok(id.clone());
        }
        let ids: Vec<&str> = owning.iter().map(|a| a.profile.as_str()).collect();
        bail!(
            "several of your GitHub accounts belong to {}: {}; run gh in a repository of the one to use, or name it with `fob exec <profile> -- gh ...`",
            owners.join(", "),
            ids.join(", ")
        );
    }
    match here {
        Here::Account(id) => Ok(id),
        Here::None(why) => bail!("{why}"),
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
    git
}

fn git_output(args: &[&str]) -> Option<String> {
    let out = probe(git().args(args))?;
    let text = String::from_utf8_lossy(&out).trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// What `command` printed, when it succeeded within [`Limits::PROBE`].
fn probe(command: &mut Command) -> Option<Vec<u8>> {
    process::run(command, None, Limits::PROBE)
        .ok()
        .and_then(process::Finished::success)
}

/// Executable file names `gh` can have on this platform.
fn gh_names() -> &'static [&'static str] {
    if cfg!(windows) {
        &["gh.exe", "gh.cmd", "gh.bat"]
    } else {
        &["gh"]
    }
}

/// Whether `path` is a regular file that can be executed on this platform.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// The real gh on `PATH`: the first executable `gh` that is not a fob shim.
fn real_gh() -> anyhow::Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for name in gh_names() {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) && !is_shim(&candidate) {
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

/// Candidate `config.yml` directories for `gh` on this platform.
fn gh_config_dirs() -> Vec<PathBuf> {
    if let Some(dir) = std::env::var_os("GH_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return vec![PathBuf::from(dir)];
    }
    let mut dirs = Vec::new();
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(appdata).join("GitHub CLI"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg).join("gh"));
    }
    if let Some(home) = std::env::home_dir() {
        dirs.push(home.join(".config").join("gh"));
    }
    dirs
}

/// Strips a single layer of YAML single or double quotes around a scalar,
/// unescaping doubled single quotes (`''`) or basic double-quoted escapes.
fn unquote_yaml_scalar(value: &str) -> String {
    if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    value.to_string()
}

/// Matches a YAML mapping line (`key: rest`, `"key": rest`, `'key': rest`) for
/// `name` at column 0 and returns the trimmed value after `:`.
fn strip_yaml_key<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line
        .strip_prefix(name)
        .and_then(|r| r.strip_prefix(':'))
        .or_else(|| {
            line.strip_prefix('"')
                .and_then(|r| r.strip_prefix(name))
                .and_then(|r| r.strip_prefix("\":"))
        })
        .or_else(|| {
            line.strip_prefix('\'')
                .and_then(|r| r.strip_prefix(name))
                .and_then(|r| r.strip_prefix("':"))
        })?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

/// Extracts alias `name`'s expansion from `gh alias list` YAML output,
/// supporting inline scalars, quoted keys/values, and YAML block scalars
/// (`|`, `|-`, `>`, `>-`).
pub(crate) fn parse_alias_list(list: &str, name: &str) -> Option<String> {
    let mut lines = list.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(value) = strip_yaml_key(line, name) else {
            continue;
        };
        if matches!(value, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let folded = value.starts_with('>');
            let mut block = Vec::new();
            let mut indent: Option<usize> = None;
            while let Some(&next) = lines.peek() {
                if next.trim().is_empty() {
                    block.push("");
                    lines.next();
                    continue;
                }
                let leading = next.len() - next.trim_start_matches(' ').len();
                if leading == 0 {
                    break;
                }
                let base = *indent.get_or_insert(leading);
                let cut = base.min(leading);
                block.push(&next[cut..]);
                lines.next();
            }
            while block.last() == Some(&"") {
                block.pop();
            }
            let sep = if folded { " " } else { "\n" };
            return Some(block.join(sep));
        }
        return Some(unquote_yaml_scalar(value));
    }
    None
}

/// Whether `config.yml` mentions `name` as a YAML key (plain or quoted).
fn config_mentions_alias(config: &str, name: &str) -> bool {
    config
        .lines()
        .any(|line| strip_yaml_key(line.trim_start(), name).is_some())
}

/// The alias `name` stands for in gh's configuration, when it has one.
/// `gh alias list` costs a gh start-up, so it only runs when the config
/// file mentions the name.
fn alias_expansion(gh: &Path, name: &str) -> Option<String> {
    let mentioned = gh_config_dirs()
        .into_iter()
        .filter_map(|dir| std::fs::read_to_string(dir.join("config.yml")).ok())
        .any(|config| config_mentions_alias(&config, name));
    if !mentioned {
        return None;
    }
    let out = probe(Command::new(gh).args(["alias", "list"]))?;
    let list = String::from_utf8_lossy(&out);
    parse_alias_list(&list, name)
}

/// Whether `a` and `b` name the same directory, resolving symlinks when
/// possible and ignoring ASCII case on Windows.
fn same_dir(a: &Path, b: &Path) -> bool {
    let a = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let b = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    if cfg!(windows) {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

/// `fob shim gh`: writes a `gh` into `dir` that runs `fob gh`.
pub(crate) fn shim(tool: &str, dir: Option<&Path>, force: bool) -> anyhow::Result<()> {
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
    let first = std::env::split_paths(&path)
        .find(|d| gh_names().iter().any(|n| is_executable_file(&d.join(n))));
    if !first.as_deref().is_some_and(|d| same_dir(d, &dir)) {
        eprintln!(
            "fob: put {} before gh's own directory on PATH, or `gh` still runs the real one",
            dir.display()
        );
    }
    Ok(())
}

impl App {
    /// The signed-in GitHub accounts, from the last sync, and any whose
    /// stored sign-in could not be read.
    fn github_accounts(&self) -> (Vec<Account>, Vec<FailedAccount>) {
        let mut accounts = Vec::new();
        let mut failed = Vec::new();
        for profile in self.cache.all() {
            if let Target::GitHub { login, orgs } = &profile.target {
                let account = Account {
                    profile: profile.id.clone(),
                    login: login.clone(),
                    orgs: orgs.clone(),
                };
                match github::is_signed_in(&profile.integration) {
                    Ok(true) => accounts.push(account),
                    Ok(false) => {}
                    Err(e) => failed.push(FailedAccount {
                        account,
                        integration: profile.integration.clone(),
                        error: format!("{e:#}"),
                    }),
                }
            }
        }
        (accounts, failed)
    }

    /// The account gh uses here, as git chooses it for `git push`: the one
    /// git names in `credential.https://github.com.username`, from global
    /// config and its `includeIf` sections only, never a repository's own.
    /// Inside a tree an `includeIf` section names that tree's account;
    /// elsewhere, inside a repository or not, the global value applies,
    /// usually your own account. Without one, the only signed-in account.
    fn account_here(&self) -> anyhow::Result<(Here, Vec<UnreadableSignIn>)> {
        let in_repo = git_output(&["rev-parse", "--git-dir"]).is_some();
        let username = git_output(&[
            "config",
            "--global",
            "--includes",
            "--get",
            "credential.https://github.com.username",
        ]);
        let (choice, unreadable) =
            github::choose_for_git_with_warnings(&self.config, username.as_deref())?;
        let here = match choice {
            GitChoice::Use { integration, login } => {
                Here::Account(github::profile_id(&integration, &login))
            }
            GitChoice::Refuse(_) if !in_repo && username.is_none() => {
                Here::None(OUTSIDE.to_string())
            }
            GitChoice::Refuse(why) => Here::None(why),
            GitChoice::NotOurs => match (&username, in_repo) {
                (Some(username), _) => Here::None(format!(
                    "git names {username} here (credential.https://github.com.username), which no github integration signs in as; add it with `fob add github <name> --username {username}`, or run `gh` without the shim"
                )),
                (None, true) => Here::None(
                    "no GitHub account is signed in; `fob add github`, then `fob login`"
                        .to_string(),
                ),
                (None, false) => Here::None(OUTSIDE.to_string()),
            },
        };
        Ok((here, unreadable))
    }

    /// `fob gh <args>`: runs the real gh with the token of the account for
    /// the repository the command acts on.
    pub(crate) async fn gh(&mut self, args: &[String]) -> anyhow::Result<ExitCode> {
        let depth: u32 = std::env::var(SHIM_DEPTH_VAR)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if depth >= MAX_SHIM_DEPTH {
            bail!(
                "fob gh was invoked recursively ({depth} levels deep); check that PATH contains the real gh, not another wrapper pointing back to fob"
            );
        }
        let next_depth = (depth + 1).to_string();
        let gh = real_gh()?;
        let checked = expand_alias(args, |name| alias_expansion(&gh, name));
        check_auth(&checked)?;
        if is_local_command(&checked) {
            let mut cmd = Command::new(&gh);
            cmd.args(args);
            for var in TOKEN_VARS.iter().chain(GIT_VARS) {
                cmd.env_remove(var);
            }
            cmd.env_remove(omnifob_core::context::VAULT_PASSPHRASE_VAR);
            cmd.env(SHIM_DEPTH_VAR, &next_depth);
            return crate::exec::run_replacing(cmd, &gh.display().to_string(), || {});
        }
        let target = resolve_target(
            &checked,
            std::env::var("GH_REPO").ok().as_deref(),
            std::env::var("GH_HOST").ok().as_deref(),
        );
        let owners = match target {
            TargetHost::Enterprise(host) => {
                tracing::debug!("gh targets GitHub Enterprise host {host}; passing through");
                let mut cmd = Command::new(&gh);
                cmd.args(args);
                cmd.env_remove(omnifob_core::context::VAULT_PASSPHRASE_VAR);
                cmd.env(SHIM_DEPTH_VAR, &next_depth);
                return crate::exec::run_replacing(cmd, &gh.display().to_string(), || {});
            }
            TargetHost::GitHubOwners(owners) => owners,
            TargetHost::GitHub => Vec::new(),
        };
        if TOKEN_VARS[..2]
            .iter()
            .any(|v| std::env::var_os(v).is_some())
            && std::env::var_os("OMNIFOB_PROFILE").is_none()
            && depth == 0
        {
            eprintln!(
                "fob: ignoring GH_TOKEN/GITHUB_TOKEN from the environment; gh gets the token of this repository's account"
            );
        }
        let (accounts, failed) = self.github_accounts();
        let explicit = std::env::var("OMNIFOB_PROFILE").ok();
        let mut skipped: Vec<UnreadableSignIn> = failed
            .iter()
            .map(|f| UnreadableSignIn {
                integration: f.integration.clone(),
                error: f.error.clone(),
            })
            .collect();
        let picked = pick(
            &accounts,
            &failed,
            explicit.as_deref(),
            &owners,
            || match self.account_here() {
                Ok((here, more)) => {
                    for u in more {
                        if !skipped.iter().any(|s| s.integration == u.integration) {
                            skipped.push(u);
                        }
                    }
                    here
                }
                Err(e) => {
                    tracing::debug!("finding this repository's account: {e:#}");
                    Here::None(format!("{e:#}"))
                }
            },
        )?;
        for u in &skipped {
            eprintln!(
                "fob: warning: skipping '{}': could not read its sign-in ({}); unlock the keychain or run `fob login {}`",
                u.integration, u.error, u.integration
            );
        }
        let id = picked;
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
        let audit = |event| self.audit(&profile, event, "env", creds.expires_at, None);
        audit(omnifob_core::audit::Event::Launch);
        tracing::debug!("gh runs as {id}");
        let token = creds.env["GH_TOKEN"].clone();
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
        cmd.env(SHIM_DEPTH_VAR, &next_depth);
        cmd.env("OMNIFOB_PROFILE", id);
        crate::exec::run_replacing(cmd, &gh.display().to_string(), || {
            audit(omnifob_core::audit::Event::LaunchFailed);
        })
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
        // A value with a t is not the flag, including attached `-h<hostname>`.
        for ok in [
            "auth status --hostname=test.example",
            "auth status --hostname test.example",
            "auth status -hgithub.com",
            "auth status -ahgithub.com",
            "auth status -h -t-host",
            "auth status -- -t",
        ] {
            assert!(check_auth(&args(ok)).is_ok(), "{ok}");
        }
        assert!(check_auth(&args("auth status -thgithub.com")).is_err());
    }

    #[test]
    fn local_commands_skip_account_selection() {
        for local in [
            "",
            "--version",
            "--help",
            "-h",
            "help",
            "help pr",
            "version",
            "completion -s zsh",
            "pr list --help",
            "pr -h",
            "auth help",
            "auth --help",
            "auth -h",
        ] {
            assert!(is_local_command(&args(local)), "{local}");
        }
        for remote in [
            "pr list",
            "auth status",
            "auth status -h github.com",
            "pr list -- --help",
        ] {
            assert!(!is_local_command(&args(remote)), "{remote}");
        }
    }

    #[test]
    fn aliases_are_checked_as_what_they_run() {
        let aliases = |name: &str| match name {
            "li" => Some("auth login".to_string()),
            "co" => Some("pr checkout".to_string()),
            "sh" => Some("!gh auth token".to_string()),
            "pulls" => Some("api repos/$1/pulls --jq '.[].title'".to_string()),
            "mine" => Some("pr list --search \"is:open author:@me\"".to_string()),
            _ => None,
        };
        let expanded = expand_alias(&args("li --web"), aliases);
        assert_eq!(expanded, args("auth login --web"));
        assert!(check_auth(&expanded).is_err());
        assert_eq!(
            expand_alias(&args("co 12"), aliases),
            args("pr checkout 12")
        );
        assert_eq!(
            expand_alias(&args("pulls acme/web"), aliases),
            vec!["api", "repos/acme/web/pulls", "--jq", ".[].title"]
        );
        assert_eq!(
            expand_alias(&args("mine"), aliases),
            vec!["pr", "list", "--search", "is:open author:@me"]
        );
        // Shell aliases and built-ins stay as they are.
        assert_eq!(expand_alias(&args("sh"), aliases), args("sh"));
        assert_eq!(
            expand_alias(&args("auth status"), |_| unreachable!()),
            args("auth status")
        );
    }

    #[test]
    fn alias_list_parser_handles_yaml_quotes_and_blocks() {
        let yaml = "\
co: pr checkout
\"li\": 'auth login'
multi: |-
    pr list
    --state open
quoted: \"pr list --search \\\"is:open\\\"\"
";
        assert_eq!(parse_alias_list(yaml, "co").as_deref(), Some("pr checkout"));
        assert_eq!(parse_alias_list(yaml, "li").as_deref(), Some("auth login"));
        assert_eq!(
            parse_alias_list(yaml, "multi").as_deref(),
            Some("pr list\n--state open")
        );
        assert_eq!(
            parse_alias_list(yaml, "quoted").as_deref(),
            Some("pr list --search \"is:open\"")
        );
        assert!(config_mentions_alias(
            "aliases:\n  \"li\": auth login\n",
            "li"
        ));
        assert!(config_mentions_alias(
            "aliases:\n  'co': pr checkout\n",
            "co"
        ));
        assert!(!config_mentions_alias("aliases:\n  col: pr list\n", "co"));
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
        assert_eq!(
            owner("pr view -w https://github.com/Acme/web/pull/3").as_deref(),
            Some("Acme")
        );
        assert_eq!(owner("repo clone acme/web").as_deref(), Some("acme"));
        assert_eq!(
            owner("repo clone git@github.com:acme/web.git").as_deref(),
            Some("acme")
        );
        assert_eq!(owner("api repos/acme/web/pulls").as_deref(), Some("acme"));
        assert_eq!(
            owner("api -X POST repos/acme/web/issues").as_deref(),
            Some("acme")
        );
        assert_eq!(
            owner("api https://api.github.com/repos/acme/web/pulls").as_deref(),
            Some("acme")
        );
        assert_eq!(owner("api /orgs/acme/teams").as_deref(), Some("acme"));
        // Flag values and prose URLs are not mistaken for the target repository.
        let prose_args: Vec<String> = [
            "pr",
            "create",
            "--title",
            "Fix",
            "--body",
            "See https://github.com/other/repo/issues/1",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(named_owner(&prose_args, None), None);
        assert_eq!(
            owner("pr create --body https://github.com/other/repo"),
            None
        );
        assert_eq!(owner("pr list -- --repo acme/web"), None);
        // Nothing named, another host, or not a repository.
        for none in [
            "pr list",
            "api user",
            "api users",
            "repo list",
            "repo list -L 50",
            "repo create my-repo --public",
            "pr list -R ghe.example.com/acme/web",
            "pr view 12",
            "project list --owner @me",
            "search repos --owner @me --owner acme",
            "repo read-file README.md -o acme",
            "search repos -- --owner acme",
        ] {
            assert_eq!(owner(none), None, "{none}");
        }
        assert_eq!(
            named_owner(&args("pr list"), Some("acme/web")).as_deref(),
            Some("acme")
        );
        // Explicit -R on an Enterprise host does not fall through to GH_REPO.
        assert_eq!(
            resolve_target(
                &args("pr list -R ghe.example.com/acme/web"),
                Some("personal/app"),
                None
            ),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(&args("auth status --hostname ghe.example.com"), None, None),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(&args("auth status -hghe.example.com"), None, None),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(&args("pr list"), None, Some("ghe.example.com")),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(&args("pr list -R acme/web"), None, Some("ghe.example.com")),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(
                &args("pr list -R github.com/acme/web"),
                None,
                Some("ghe.example.com")
            ),
            TargetHost::GitHubOwners(vec!["acme".to_string()])
        );
    }

    #[test]
    fn owner_only_commands_and_resource_urls_give_the_owner() {
        let owner = |text: &str| named_owner(&args(text), None);
        // `gh api users/OWNER/...` and `https://api.github.com/users/OWNER/...`
        for cmd in [
            "api users/acme/repos",
            "api /users/acme",
            "api users/acme?per_page=100",
            "api https://api.github.com/users/acme/repos",
            "api https://api.github.com/users/acme?foo=1",
        ] {
            assert_eq!(owner(cmd).as_deref(), Some("acme"), "{cmd}");
        }
        // `gh repo list OWNER` (and `ls`) and `gh repo create OWNER/REPO` (and `new`)
        for cmd in [
            "repo list acme",
            "repo ls acme --limit 100",
            "repo list -L 50 acme",
            "repo list --visibility public acme",
            "repo create acme/web --public",
            "repo new acme/web --private",
            "repo create --template other/tpl acme/web --public",
        ] {
            assert_eq!(owner(cmd).as_deref(), Some("acme"), "{cmd}");
        }
        // `--owner` / `--org` and `-o` where it means org or owner
        for cmd in [
            "search repos --owner acme",
            "search repos --owner=acme --visibility=public",
            "search issues --owner acme bug",
            "search prs --owner=acme",
            "search code --owner acme foo",
            "search commits --owner acme fix",
            "project list --owner acme",
            "project view 1 --owner=acme",
            "project item-add 1 --owner acme --url https://github.com/other/repo/issues/5",
            "project link 1 --owner acme --repo my_repo",
            "secret list --org acme",
            "secret set TOKEN --org=acme",
            "secret list -o acme",
            "secret list -oacme",
            "variable list --org acme",
            "variable get VAR -o acme",
            "ruleset list --org acme",
            "rs ls -o acme",
            "attestation verify foo.tar.gz --owner acme",
            "attestation download foo.tar.gz -o acme",
            "codespace list -o acme",
            "status -o acme",
            "repo fork upstream/project --org acme",
            "repo fork https://github.com/upstream/project --org acme",
        ] {
            assert_eq!(owner(cmd).as_deref(), Some("acme"), "{cmd}");
        }
        // `--resource` URLs (both space-separated and `=`)
        for cmd in [
            "event listen --resource https://github.com/acme/web/pull/12 --event com.github.pull_request.state.changed.v1",
            "event listen --resource=https://github.com/acme/web/pull/12 --timeout 5m",
            "event subscription create --resource=https://github.com/acme/web/pull/12",
            "event listen --resource=https://api.github.com/repos/acme/web/pulls/12",
        ] {
            assert_eq!(owner(cmd).as_deref(), Some("acme"), "{cmd}");
        }
        // Multiple `--owner` values (repeated and comma-separated), deduplicated case-insensitively.
        assert_eq!(
            named_owner(&args("search repos --owner acme --owner ACME"), None).as_deref(),
            Some("acme")
        );
        assert_eq!(
            named_owners(&args("search repos --owner acme --owner beta"), None),
            vec!["acme", "beta"]
        );
        assert_eq!(
            named_owners(&args("search repos --owner=acme,beta"), None),
            vec!["acme", "beta"]
        );
        // Non-github.com hosts still resolve as Enterprise.
        assert_eq!(
            resolve_target(
                &args("repo create ghe.example.com/acme/web --public"),
                None,
                None
            ),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(
                &args("event listen --resource=https://ghe.example.com/acme/web/pull/1"),
                None,
                None
            ),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(
                &args("search repos --owner acme"),
                None,
                Some("ghe.example.com")
            ),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(&args("api users/acme/repos"), None, Some("ghe.example.com")),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(
                &args("secret list --org acme --hostname ghe.example.com"),
                None,
                None
            ),
            TargetHost::Enterprise("ghe.example.com".to_string())
        );
        assert_eq!(
            resolve_target(
                &args("event listen --resource=https://github.com/acme/web/pull/1"),
                None,
                Some("ghe.example.com")
            ),
            TargetHost::GitHubOwners(vec!["acme".to_string()])
        );
    }

    fn account(profile: &str, login: &str, orgs: &[&str]) -> Account {
        Account {
            profile: profile.into(),
            login: login.into(),
            orgs: orgs.iter().map(|o| o.to_string()).collect(),
        }
    }

    fn owners(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_string()).collect()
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
            account("third/dys/github", "dys", &["dys-org"]),
        ];
        let here_me = || Here::Account("me/octocat/github".into());
        // -R silver/x from a repository of the other account: silver's.
        assert_eq!(
            pick(&accounts, &[], None, &owners(&["silver"]), here_me).unwrap(),
            "silver/jdoe-silver/github"
        );
        assert_eq!(
            pick(&accounts, &[], None, &owners(&["OctoCat"]), here_me).unwrap(),
            "me/octocat/github"
        );
        // An owner both belong to: the current repository's, if it is one.
        assert_eq!(
            pick(&accounts, &[], None, &owners(&["oss-club"]), here_me).unwrap(),
            "me/octocat/github"
        );
        let error = pick(&accounts, &[], None, &owners(&["oss-club"]), || {
            Here::None("outside".into())
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("several of your GitHub accounts belong to oss-club"),
            "{error}"
        );
        // Multiple owners belonging to the same account route to that account.
        assert_eq!(
            pick(
                &accounts,
                &[],
                None,
                &owners(&["jdoe-silver", "silver"]),
                here_me
            )
            .unwrap(),
            "silver/jdoe-silver/github"
        );
        // One owned login plus an unrelated upstream login routes to the owning account.
        assert_eq!(
            pick(
                &accounts,
                &[],
                None,
                &owners(&["silver", "rust-lang"]),
                here_me
            )
            .unwrap(),
            "silver/jdoe-silver/github"
        );
        // Multiple owners belonging to different accounts narrow to `here` if it is one,
        // and refuse from a third account or outside a repository.
        assert_eq!(
            pick(
                &accounts,
                &[],
                None,
                &owners(&["octocat", "silver"]),
                here_me
            )
            .unwrap(),
            "me/octocat/github"
        );
        let error = pick(
            &accounts,
            &[],
            None,
            &owners(&["octocat", "silver"]),
            || Here::Account("third/dys/github".into()),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("several of your GitHub accounts belong to octocat, silver"),
            "{error}"
        );
        // An owner none belongs to (upstream), or none named: the repository's.
        assert_eq!(
            pick(&accounts, &[], None, &owners(&["rust-lang"]), here_me).unwrap(),
            "me/octocat/github"
        );
        assert_eq!(
            pick(&accounts, &[], None, &[], here_me).unwrap(),
            "me/octocat/github"
        );
        let error = pick(&accounts, &[], None, &[], || {
            Here::None("run gh in a repository".into())
        })
        .unwrap_err()
        .to_string();
        assert_eq!(error, "run gh in a repository");
        // An owner fob knows still wins even when the current directory has no fob account.
        assert_eq!(
            pick(&accounts, &[], None, &owners(&["silver"]), || {
                Here::None("not configured".into())
            })
            .unwrap(),
            "silver/jdoe-silver/github"
        );
        // An explicit profile wins, without asking git.
        assert_eq!(
            pick(
                &accounts,
                &[],
                Some("silver/jdoe-silver/github"),
                &owners(&["octocat"]),
                || unreachable!()
            )
            .unwrap(),
            "silver/jdoe-silver/github"
        );
        // One that is not a GitHub account is ignored.
        assert_eq!(
            pick(&accounts, &[], Some("aws/dev/Admin"), &[], here_me).unwrap(),
            "me/octocat/github"
        );

        // A failed account does not block picking a healthy one, but fails
        // with cause and fix when it is the account named or matched.
        let failed = vec![FailedAccount {
            account: account("broken/work-user/github", "work-user", &["work-org"]),
            integration: "broken".into(),
            error: "keychain locked".into(),
        }];
        assert_eq!(
            pick(&accounts, &failed, None, &owners(&["silver"]), here_me).unwrap(),
            "silver/jdoe-silver/github"
        );
        let err = pick(&accounts, &failed, None, &owners(&["work-org"]), here_me)
            .unwrap_err()
            .to_string();
        assert!(err.contains("broken"), "{err}");
        assert!(err.contains("keychain locked"), "{err}");
        assert!(err.contains("fob login broken"), "{err}");
        let err = pick(
            &accounts,
            &failed,
            Some("broken/work-user/github"),
            &[],
            here_me,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("broken"), "{err}");
        assert!(err.contains("keychain locked"), "{err}");
        assert!(err.contains("fob login broken"), "{err}");
    }
}
