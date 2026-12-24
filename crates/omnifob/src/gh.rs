//! `fob gh` and `fob shim gh`: gh run as the GitHub account for the
//! repository it acts on, with the guards of a hand-written gh wrapper.
//!
//! The account comes from, in order: a GitHub profile `fob exec` or
//! `fob use` named; the owner of a repository or account the command names
//! ([`target`]), matched against each account's login and organisations; the
//! current repository, through the username git's `includeIf` sets for it, as
//! git itself chooses. Anything else is refused with what to do, rather than
//! guessing an account. So is an account that is named but signed out: the
//! choice is made before any token is fetched, and never falls to another one.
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

mod target;

use target::{TargetHost, resolve_target};

use crate::App;
use crate::files::write_atomically;

/// What marks a file as a fob shim, so the real gh is never one: in the first
/// lines of a script, at the end of a program.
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

/// An alias's `expansion` with `extra` in the place of `$1` and so on, and
/// what is left of it after that, in words. As in gh, the arguments go in
/// before the text is split, and one without a place is dropped while the
/// text has places left.
fn fill_alias(expansion: &str, extra: &[String]) -> Vec<String> {
    let mut text = expansion.to_string();
    let mut after = Vec::new();
    for (i, arg) in extra.iter().enumerate() {
        if text.contains('$') {
            text = text.replace(&format!("${}", i + 1), arg);
        } else {
            after.push(arg.clone());
        }
    }
    let mut words = split_shell_words(&text);
    words.extend(after);
    words
}

/// How many aliases may stand for one another before fob gives up; gh itself
/// has no limit.
const MAX_ALIASES: usize = 10;

/// The longest name an alias can have, in words: gh lets one sit under a
/// command, as in `gh alias set 'issue mine' ...`.
const MAX_ALIAS_WORDS: usize = 4;

/// `args` with a gh alias in the command's place replaced by what it runs;
/// `expansion` looks one up. gh runs the result as a command line of its own,
/// so an alias may stand for another. Shell aliases (`!...`) run commands no
/// first word can police, and are left as they are.
pub(crate) fn expand_aliases(
    args: &[String],
    expansion: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Vec<String>> {
    let mut args = args.to_vec();
    for _ in 0..MAX_ALIASES {
        match expand_alias(&args, &expansion) {
            Some(expanded) => args = expanded,
            None => return Ok(args),
        }
    }
    bail!("gh's aliases stand for one another without end; see `gh alias list`")
}

fn expand_alias(
    args: &[String],
    expansion: impl Fn(&str) -> Option<String>,
) -> Option<Vec<String>> {
    let at = command_index(args)?;
    // gh never lets an alias shadow a built-in command, and nothing but two
    // of gh's own subcommands passes `check_auth`.
    if args[at] == "auth" {
        return None;
    }
    let (end, expanded) = (at + 1..=args.len().min(at + MAX_ALIAS_WORDS))
        .take_while(|end| !args[end - 1].starts_with('-'))
        .find_map(|end| Some((end, expansion(&args[at..end].join(" "))?)))?;
    if expanded.trim_start().starts_with('!') {
        return None;
    }
    let words = fill_alias(&expanded, &args[end..]);
    // An alias that starts with its own name shadows a command: gh ignores it.
    if words.is_empty() || words.starts_with(&args[at..end]) {
        return None;
    }
    Some(words)
}

/// Whether `args` is a local command (`gh`, `--version`, `--help`, `help`,
/// `version`, `completion`, `alias`, `config`, or `<cmd> --help`), which gh
/// runs without a sign-in.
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
        "accessibility" | "a11y" | "alias" | "completion" | "config" | "help" | "licenses"
        | "version" => true,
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

/// A GitHub account in the config, with the organisations the last sync
/// recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    pub(crate) profile: String,
    pub(crate) integration: String,
    pub(crate) login: String,
    pub(crate) orgs: Vec<String>,
    pub(crate) sign_in: SignIn,
}

/// Whether an account can be used, without reading its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignIn {
    Ready,
    SignedOut,
    /// Its stored sign-in could not be read, and why.
    Unreadable(String),
}

impl Account {
    fn owns(&self, owner: &str) -> bool {
        self.login.eq_ignore_ascii_case(owner)
            || self.orgs.iter().any(|o| o.eq_ignore_ascii_case(owner))
    }

    /// The profile to run gh as, or why this account cannot be used.
    /// `because` says why it is this one.
    fn chosen(&self, because: &str) -> anyhow::Result<String> {
        let name = &self.integration;
        let why = match &self.sign_in {
            SignIn::Ready => return Ok(self.profile.clone()),
            SignIn::SignedOut => {
                format!(
                    "'{name}' is signed out, and is the account for {because}; run `fob login {name}`"
                )
            }
            SignIn::Unreadable(error) => {
                format!("{} (the account for {because})", unreadable(name, error))
            }
        };
        Err(Coded::new(Code::LoginRequired, why)
            .with("integration", name.as_str())
            .with("run", format!("fob login {name}"))
            .into())
    }
}

/// What is wrong with a sign-in that cannot be read, and what to do.
fn unreadable(integration: &str, error: &str) -> String {
    format!(
        "could not read the sign-in of '{integration}': {error}; unlock the keychain or run `fob login {integration}`"
    )
}

/// Which account the current repository uses, as git would choose it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Here {
    /// The profile id of the account.
    Account(String),
    /// Why there is none, for the message.
    None(String),
}

/// Picks the account for a gh command: the explicit profile, else the one
/// account that owns or belongs to any named owner in `owners`, else the
/// current repository's. Several accounts matching `owners` are narrowed to
/// the current repository's.
///
/// A sign-in that cannot be read still counts as a match, so a locked
/// keychain never changes which account is used. One that is signed out
/// counts when no other matches: it was named, and nothing else is.
pub(crate) fn pick(
    accounts: &[Account],
    explicit: Option<&str>,
    owners: &[String],
    here: impl FnOnce() -> Here,
) -> anyhow::Result<String> {
    if let Some(account) = explicit.and_then(|id| accounts.iter().find(|a| a.profile == id)) {
        return account.chosen("this shell or `fob exec`");
    }
    let (signed_out, matching): (Vec<&Account>, Vec<&Account>) = accounts
        .iter()
        .filter(|a| owners.iter().any(|o| a.owns(o)))
        .partition(|a| a.sign_in == SignIn::SignedOut);
    let matching = if matching.is_empty() {
        signed_out
    } else {
        matching
    };
    let named = owners.join(", ");
    if let [one] = matching.as_slice() {
        return one.chosen(&named);
    }
    match here() {
        Here::Account(id) if matching.is_empty() || matching.iter().any(|a| a.profile == id) => {
            Ok(id)
        }
        Here::None(why) if matching.is_empty() => bail!("{why}"),
        _ => {
            let ids: Vec<&str> = matching.iter().map(|a| a.profile.as_str()).collect();
            let mut message = format!(
                "several of your GitHub accounts belong to {named}: {}; run gh in a repository of the one to use, or name it with `fob exec <profile> -- gh ...`",
                ids.join(", ")
            );
            for account in &matching {
                if let SignIn::Unreadable(error) = &account.sign_in {
                    message = format!("{message}; {}", unreadable(&account.integration, error));
                }
            }
            Err(Coded::new(Code::ProfileAmbiguous, message).into())
        }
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

/// Whether `file` may be a shim, also one changed by hand: its first or last
/// bytes carry the mark. Taking a shim for the real gh would run fob forever,
/// so this errs on the side of the shim; [`wrote_shim`] is for replacing one.
fn is_shim(file: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    const NEAR: u64 = 256;
    let Ok(mut f) = std::fs::File::open(file) else {
        return false;
    };
    let len = f.metadata().map_or(0, |m| m.len());
    [0, len.saturating_sub(NEAR)].into_iter().any(|start| {
        let mut part = Vec::new();
        f.seek(SeekFrom::Start(start)).is_ok()
            && f.by_ref().take(NEAR).read_to_end(&mut part).is_ok()
            && String::from_utf8_lossy(&part).contains(SHIM_MARK)
    })
}

/// Whether `file` is just what a `fob shim` wrote, of this release or an
/// earlier one, so nothing is lost with it. A launcher of the user's own that
/// only mentions the mark is not.
fn wrote_shim(file: &Path) -> bool {
    let Ok(bytes) = std::fs::read(file) else {
        return false;
    };
    let marked = |line: &str| line.starts_with(SHIM_MARK);
    // `gh.exe`, a copy of fob with the mark as its last line.
    if bytes.starts_with(b"MZ") {
        let last = bytes
            .strip_suffix(b"\n")
            .and_then(|b| b.rsplit(|b| *b == b'\n').next());
        return last.is_some_and(|line| marked(&String::from_utf8_lossy(line)));
    }
    let text = String::from_utf8_lossy(&bytes);
    match text.lines().collect::<Vec<_>>()[..] {
        ["#!/bin/sh", about, "exec fob gh \"$@\""] => about.strip_prefix("# ").is_some_and(marked),
        // `gh.cmd`, before 0.36.
        [about, "@fob gh %*"] => about.strip_prefix("@rem ").is_some_and(marked),
        _ => false,
    }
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

/// The files in the shim's directory that a shell may run when `gh` is typed,
/// the shim first. PowerShell prefers `gh.ps1` to `gh.exe`, and Git Bash `gh`.
const SHIM_NAMES: &[&str] = if cfg!(windows) {
    &["gh.exe", "gh", "gh.cmd", "gh.bat", "gh.ps1"]
} else {
    &["gh"]
};

/// What the shim is made of. On Unix it is a script. On Windows it is this
/// program with the mark at its end, which [`run_as_shim`] turns into `fob gh`:
/// every shell and program starts a `gh.exe` with the arguments it was given,
/// while cmd reads the `&` and `|` in those of a batch file, PowerShell splits
/// the `a,b` in those of a script or refuses scripts, and a program that uses
/// no shell finds neither.
fn shim_contents() -> anyhow::Result<Vec<u8>> {
    let about = format!(
        "{SHIM_MARK} gh runs as the GitHub account of the repository it acts on (fob help gh)"
    );
    if !cfg!(windows) {
        return Ok(format!("#!/bin/sh\n# {about}\nexec fob gh \"$@\"\n").into_bytes());
    }
    let fob = std::env::current_exe().context("finding fob's own program")?;
    let mut program = std::fs::read(&fob).with_context(|| format!("reading {}", fob.display()))?;
    program.extend_from_slice(format!("\n{about}\n").as_bytes());
    Ok(program)
}

/// Runs `fob gh` with this program's arguments when it is the shim, a copy of
/// fob named `gh.exe`. The copy does nothing else, and starts the `fob` on
/// `PATH`, so it stays right when fob is upgraded.
#[cfg(windows)]
pub(crate) fn run_as_shim() -> Option<ExitCode> {
    let program = std::env::current_exe().ok()?;
    if !program.file_stem()?.eq_ignore_ascii_case("gh") {
        return None;
    }
    let mut cmd = Command::new("fob");
    cmd.arg("gh").args(std::env::args_os().skip(1));
    Some(
        crate::exec::run_replacing(cmd, "fob from PATH", |_| {}).unwrap_or_else(|e| {
            eprintln!("fob: {e:#}");
            ExitCode::FAILURE
        }),
    )
}

/// `fob shim gh`: writes a `gh` into `dir` that runs `fob gh`, and removes
/// the files there that a shell could run instead of it.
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
    let files: Vec<PathBuf> = SHIM_NAMES.iter().map(|name| dir.join(name)).collect();
    // Check every file before touching one, so a refusal changes nothing.
    for file in &files {
        // A link that leads nowhere is there too.
        let exists = file.symlink_metadata().is_ok();
        if exists && !wrote_shim(file) && !force {
            bail!(
                "{} exists and is not fob's shim; move it away, or pass --force to replace it",
                file.display()
            );
        }
    }
    let (shim, others) = files.split_first().context("the shim has no name")?;
    // Written through, a link would lose the program it leads to, which may
    // well be the real gh. One to a shim (a dotfiles manager's) stays.
    if shim.is_symlink() && !wrote_shim(shim) {
        std::fs::remove_file(shim).with_context(|| format!("removing {}", shim.display()))?;
    }
    write_atomically(shim, shim_contents()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(shim, std::fs::Permissions::from_mode(0o755))?;
    }
    eprintln!("fob: wrote {}", shim.display());
    for file in others.iter().filter(|f| f.symlink_metadata().is_ok()) {
        std::fs::remove_file(file).with_context(|| format!("removing {}", file.display()))?;
        eprintln!("fob: removed {}, which gh.exe replaces", file.display());
    }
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
    /// The GitHub accounts in the config, signed in or not. One that has not
    /// been synced since it was added is known by its login alone.
    fn github_accounts(&self) -> Vec<Account> {
        let github = |(name, integration): (&String, &Integration)| {
            let Integration::GitHub(c) = integration else {
                return None;
            };
            let profile = github::profile_id(name, &c.username);
            let orgs = self.cache.all().find(|p| p.id == profile);
            let orgs = match orgs.map(|p| &p.target) {
                Some(Target::GitHub { orgs, .. }) => orgs.clone(),
                _ => Vec::new(),
            };
            Some(Account {
                profile,
                integration: name.clone(),
                login: c.username.clone(),
                orgs,
                sign_in: match github::is_signed_in(name) {
                    Ok(true) => SignIn::Ready,
                    Ok(false) => SignIn::SignedOut,
                    Err(e) => SignIn::Unreadable(format!("{e:#}")),
                },
            })
        };
        self.config.integrations.iter().filter_map(github).collect()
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
        let checked = expand_aliases(args, |name| alias_expansion(&gh, name))?;
        check_auth(&checked)?;
        if is_local_command(&checked) {
            let mut cmd = Command::new(&gh);
            cmd.args(args);
            for var in TOKEN_VARS.iter().chain(GIT_VARS) {
                cmd.env_remove(var);
            }
            cmd.env_remove(omnifob_core::context::VAULT_PASSPHRASE_VAR);
            cmd.env(SHIM_DEPTH_VAR, &next_depth);
            return crate::exec::run_replacing(cmd, &gh.display().to_string(), |_| {});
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
                return crate::exec::run_replacing(cmd, &gh.display().to_string(), |_| {});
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
        let accounts = self.github_accounts();
        let explicit = std::env::var("OMNIFOB_PROFILE").ok();
        let mut skipped: Vec<UnreadableSignIn> = accounts
            .iter()
            .filter_map(|a| match &a.sign_in {
                SignIn::Unreadable(error) => Some(UnreadableSignIn {
                    integration: a.integration.clone(),
                    error: error.clone(),
                }),
                _ => None,
            })
            .collect();
        let picked = pick(&accounts, explicit.as_deref(), &owners, || {
            match self.account_here() {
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
            }
        })?;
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
        crate::exec::run_replacing(cmd, &gh.display().to_string(), audit)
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
            "alias set co https://example.com",
            "config get editor",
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
        let aliases = |name: &str| {
            let expansion = match name {
                "li" => "auth login",
                "co" => "pr checkout",
                "sh" => "!gh auth token",
                "pulls" => "api repos/$1/pulls --jq '.[].title'",
                "mine" => "pr list --search \"is:open author:@me\"",
                "in" => "pr list $1",
                // gh runs an alias's command as its own, aliases included.
                "log" => "li --web",
                "repo tok" => "auth token",
                "issue mine" => "in",
                "loop" => "pool",
                "pool" => "loop",
                // Shadows a command, so gh leaves it out.
                "pr list" => "pr list --limit 5",
                _ => return None,
            };
            Some(expansion.to_string())
        };
        let expanded = |text: &str| expand_aliases(&args(text), aliases).unwrap();
        for (text, runs) in [
            ("li --web", "auth login --web"),
            ("log", "auth login --web"),
            ("repo tok", "auth token"),
            ("co 12", "pr checkout 12"),
            ("issue mine -R acme/web", "pr list -R acme/web"),
            // Shell aliases, commands and flags stay as they are.
            ("sh", "sh"),
            ("auth status", "auth status"),
            ("repo --tok", "repo --tok"),
            ("pr list", "pr list"),
        ] {
            assert_eq!(expanded(text), args(runs), "{text}");
        }
        for text in ["li", "log", "repo tok"] {
            assert!(check_auth(&expanded(text)).is_err(), "{text}");
        }
        assert_eq!(
            expanded("pulls acme/web"),
            ["api", "repos/acme/web/pulls", "--jq", ".[].title"]
        );
        assert_eq!(
            expanded("mine"),
            ["pr", "list", "--search", "is:open author:@me"]
        );
        // An argument is split with the text it goes into.
        let words = expand_aliases(&["in".into(), "-R acme/web".into()], aliases).unwrap();
        assert_eq!(words, args("pr list -R acme/web"));
        let error = expand_aliases(&args("loop"), aliases).unwrap_err();
        assert!(error.to_string().contains("without end"), "{error}");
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

    fn account(name: &str, login: &str, orgs: &[&str], sign_in: SignIn) -> Account {
        Account {
            profile: format!("{name}/{login}/github"),
            integration: name.into(),
            login: login.into(),
            orgs: orgs.iter().map(ToString::to_string).collect(),
            sign_in,
        }
    }

    /// Who gh runs as, or what the refusal says, by: the explicit profile,
    /// the owners the command names, and the account git names here.
    #[test]
    fn the_account_follows_the_repository_not_the_directory() {
        let locked = || SignIn::Unreadable("keychain locked".into());
        let accounts = [
            account("me", "octocat", &["oss-club"], SignIn::Ready),
            account(
                "silver",
                "jdoe-silver",
                &["silver", "oss-club"],
                SignIn::Ready,
            ),
            account("third", "dys", &["dys-org"], SignIn::Ready),
            account("broken", "work-user", &["work-org", "dys-org"], locked()),
            account(
                "old",
                "past-user",
                &["past-org", "silver"],
                SignIn::SignedOut,
            ),
        ];
        let me = "me/octocat/github";
        let silver = "silver/jdoe-silver/github";
        let third = "third/dys/github";
        let outside = "";
        /// The explicit profile, the owners, the account here, and the one
        /// chosen or what the error says.
        type Case<'a> = (
            &'a str,
            &'a [&'a str],
            &'a str,
            Result<&'a str, &'a [&'a str]>,
        );
        let cases: &[Case] = &[
            // The owner named: its account, whoever the directory is for.
            ("", &["silver"], me, Ok(silver)),
            ("", &["OctoCat"], me, Ok(me)),
            ("", &["silver"], outside, Ok(silver)),
            ("", &["jdoe-silver", "silver"], me, Ok(silver)),
            // With an owner that is nobody's, as for an upstream repository.
            ("", &["silver", "rust-lang"], me, Ok(silver)),
            ("", &["rust-lang"], me, Ok(me)),
            ("", &["rust-lang"], outside, Err(&["outside"])),
            // Several accounts' owner: the directory's, if it is one of them.
            ("", &["oss-club"], me, Ok(me)),
            ("", &["octocat", "silver"], me, Ok(me)),
            (
                "",
                &["octocat", "silver"],
                third,
                Err(&["several", "octocat, silver", me, silver]),
            ),
            (
                "",
                &["oss-club"],
                outside,
                Err(&["several", "oss-club", me, silver]),
            ),
            // Nobody named.
            ("", &[], me, Ok(me)),
            ("", &[], outside, Err(&["outside"])),
            // A profile from `fob exec` or `fob use` comes first, unless it
            // is no GitHub account.
            (silver, &["octocat"], me, Ok(silver)),
            ("aws/dev/Admin", &[], me, Ok(me)),
            // A sign-in that cannot be read is nobody else's problem.
            (
                "",
                &["work-org"],
                me,
                Err(&["'broken'", "keychain locked", "fob login broken"]),
            ),
            (
                "broken/work-user/github",
                &[],
                me,
                Err(&["keychain locked", "fob login broken"]),
            ),
            // Nor does it leave an owner to the other account it belongs to.
            (
                "",
                &["dys-org"],
                me,
                Err(&["several", third, "keychain locked"]),
            ),
            ("", &["dys-org"], third, Ok(third)),
            // A signed-out account is not replaced by the directory's.
            (
                "",
                &["past-org"],
                me,
                Err(&["'old' is signed out", "past-org", "fob login old"]),
            ),
            (
                "old/past-user/github",
                &["silver"],
                me,
                Err(&["signed out", "fob login old"]),
            ),
        ];
        for (explicit, owners, here, expected) in cases {
            let case = format!("{explicit:?} {owners:?} {here:?}");
            let owners: Vec<String> = owners.iter().map(ToString::to_string).collect();
            let explicit = (!explicit.is_empty()).then_some(*explicit);
            let picked = pick(&accounts, explicit, &owners, || match *here {
                "" => Here::None("outside a repository".into()),
                id => Here::Account(id.into()),
            });
            match (picked, expected) {
                (Ok(id), Ok(expected)) => assert_eq!(id, *expected, "{case}"),
                (Err(error), Err(says)) => {
                    let error = error.to_string();
                    for part in *says {
                        assert!(error.contains(part), "{case}: {error}");
                    }
                }
                (picked, _) => panic!("{case}: {picked:?}, not {expected:?}"),
            }
        }
    }

    /// One account needs no question to git about the directory.
    #[test]
    fn git_is_asked_only_when_the_command_leaves_it_open() {
        let accounts = [account("me", "octocat", &[], SignIn::Ready)];
        let id = pick(&accounts, None, &["octocat".into()], || unreachable!()).unwrap();
        let explicit = pick(&accounts, Some(&id), &["acme".into()], || unreachable!());
        assert_eq!(explicit.unwrap(), id);
    }
}
