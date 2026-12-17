//! What a gh command line names: the host, and on github.com the owners of
//! the repositories and accounts it acts on. Nothing here signs in, reads a
//! file or asks git.
//!
//! The order is gh's own. A URL says where it is, whatever `-R` says; an
//! argument or flag counts before `GH_REPO`, which gh reads only where a
//! command names no repository. Which flags take a value, and which argument
//! is the repository, follows `gh help reference` (2.107): a value taken for
//! an argument, or the other way around, would run gh as someone else.

use omnifob_core::config::check_login;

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

/// Long flags that take the next argument when written without `=`, in every
/// command that has them. [`long_takes_value`] adds those that do so in some.
const VALUE_FLAGS: &[&str] = &[
    "add",
    "add-assignee",
    "add-blocked-by",
    "add-blocking",
    "add-label",
    "add-project",
    "add-reviewer",
    "add-sub-issue",
    "add-topic",
    "after",
    "agent",
    "app",
    "archive",
    "assignee",
    "attach",
    "attempt",
    "author",
    "author-date",
    "author-email",
    "author-name",
    "base",
    "blocked-by",
    "blocking",
    "body",
    "body-file",
    "branch",
    "branch-repo",
    "bundle",
    "cache",
    "category",
    "cert-identity",
    "cert-identity-regex",
    "cert-oidc-issuer",
    "checks",
    "codespace",
    "color",
    "commenter",
    "committer",
    "committer-date",
    "committer-email",
    "committer-name",
    "count",
    "created",
    "custom-agent",
    "custom-trusted-root",
    "data-type",
    "date",
    "days",
    "debug-file",
    "default-branch",
    "desc",
    "description",
    "devcontainer-path",
    "digest-alg",
    "dir",
    "discussion-category",
    "display-name",
    "duplicate-of",
    "env",
    "env-file",
    "event",
    "exclude",
    "extension",
    "field",
    "field-id",
    "filename",
    "filter",
    "followers",
    "fork-name",
    "forks",
    "format",
    "from-file",
    "git-protocol",
    "gitignore",
    "good-first-issues",
    "hash",
    "hash-algorithm",
    "head",
    "header",
    "help-wanted-issues",
    "homepage",
    "host",
    "hostname",
    "id",
    "idle-timeout",
    "include-forks",
    "input",
    "interactions",
    "interval",
    "involves",
    "iteration-id",
    "job",
    "jq",
    "key",
    "label",
    "language",
    "license",
    "limit",
    "location",
    "machine",
    "match",
    "match-head-commit",
    "mention",
    "mentions",
    "merged-at",
    "method",
    "milestone",
    "name",
    "notes",
    "notes-file",
    "notes-start-tag",
    "number",
    "number-topics",
    "order",
    "org",
    "output",
    "owner",
    "page",
    "parent",
    "pattern",
    "pin",
    "precompiled",
    "predicate-type",
    "preview",
    "profile",
    "project",
    "project-id",
    "query",
    "raw-field",
    "reactions",
    "readme",
    "reason",
    "recover",
    "ref",
    "remote-name",
    "remove-assignee",
    "remove-blocked-by",
    "remove-blocking",
    "remove-label",
    "remove-project",
    "remove-reviewer",
    "remove-scopes",
    "remove-sub-issue",
    "remove-topic",
    "repo",
    "repo-owner",
    "repos",
    "resource",
    "restore-version",
    "retention-period",
    "review",
    "review-requested",
    "reviewed-by",
    "reviewer",
    "scope",
    "scopes",
    "search",
    "search-type",
    "server-port",
    "signer-digest",
    "signer-repo",
    "signer-workflow",
    "single-select-option-id",
    "single-select-options",
    "size",
    "sort",
    "source-digest",
    "source-owner",
    "source-ref",
    "squash-merge-commit-message",
    "stars",
    "state",
    "subject",
    "subscription",
    "tag",
    "target",
    "target-owner",
    "team",
    "team-mentions",
    "text",
    "timeout",
    "title",
    "topic",
    "tree",
    "tuf-root",
    "tuf-url",
    "type",
    "updated",
    "upstream-remote-name",
    "url",
    "value",
    "version",
    "visibility",
    "workflow",
    "worktree",
];

/// gh's commands whose arguments name no repository, issue or account: text
/// to search for, files, tags and names. A URL among them says nothing about
/// where the command goes.
const NAMELESS_COMMANDS: &[&str] = &[
    "accessibility",
    "agent-task",
    "alias",
    "attestation",
    "auth",
    "browse",
    "cache",
    "codespace",
    "completion",
    "config",
    "copilot",
    "event",
    "gpg-key",
    "help",
    "label",
    "licenses",
    "org",
    "preview",
    "project",
    "release",
    "repo",
    "ruleset",
    "run",
    "search",
    "secret",
    "ssh-key",
    "status",
    "variable",
    "version",
    "workflow",
];

/// A command's or subcommand's own name for one of gh's aliases of it.
fn canonical(word: &str) -> &str {
    match word {
        "a11y" => "accessibility",
        "agent" | "agents" | "agent-tasks" => "agent-task",
        "at" => "attestation",
        "cs" => "codespace",
        "ext" | "extensions" => "extension",
        "rs" => "ruleset",
        "skills" => "skill",
        other => other,
    }
}

/// As [`canonical`], for the word after the command.
fn canonical_subcommand<'a>(command: &str, word: &'a str) -> &'a str {
    match (command, word) {
        (_, "ls") => "list",
        (_, "new") => "create",
        ("pr", "co") => "checkout",
        ("skill", "add") => "install",
        ("skill", "show") => "preview",
        _ => word,
    }
}

fn long_takes_value(command: &str, sub: &str, flag: &str) -> bool {
    match flag {
        "closed" | "comments" => command == "search",
        "comment" => sub != "review",
        "commit" => command == "run",
        "json" => (command, sub) != ("workflow", "run"),
        "remote" => sub == "create",
        "remove" => command == "gist",
        "shell" => command == "completion",
        "source" => command == "repo" && sub != "list",
        "status" => command == "run",
        "template" => (command, sub) != ("repo", "edit"),
        "user" => matches!(command, "auth" | "codespace" | "run"),
        _ => VALUE_FLAGS.binary_search(&flag).is_ok(),
    }
}

fn short_takes_value(command: &str, sub: &str, flag: char) -> bool {
    match flag {
        'R' => true,
        // An extension's flags are its own.
        _ if !is_built_in(command) => false,
        'A' | 'B' | 'D' | 'F' | 'H' | 'L' | 'O' | 'S' | 'T' | 'X' | 'b' | 'g' | 'j' | 'k' | 'o'
        | 'q' => true,
        'a' => {
            !matches!(command, "auth" | "browse" | "cache" | "workflow")
                && !matches!((command, sub), ("pr", "review") | ("run", "list"))
        }
        'c' => match command {
            "browse" | "codespace" | "label" | "run" => true,
            "discussion" => sub != "view",
            _ => matches!(sub, "close" | "reopen"),
        },
        'd' => match command {
            "attestation" | "gist" | "label" | "project" | "repo" => true,
            "codespace" => sub != "ssh",
            _ => false,
        },
        'e' => {
            matches!(command, "run" | "secret" | "status" | "variable")
                || (command, sub) == ("pr", "diff")
        }
        'f' => {
            matches!(command, "api" | "gist" | "secret" | "variable")
                || (command, sub) == ("workflow", "run")
        }
        'h' => {
            matches!(command, "auth" | "config")
                || (command == "repo" && matches!(sub, "create" | "edit"))
        }
        'i' => {
            command == "attestation"
                || matches!((command, sub), ("pr", "checks") | ("run", "watch"))
        }
        'l' => (command, sub) != ("issue", "develop"),
        'm' => (command, sub) != ("pr", "merge"),
        'n' => {
            matches!(command, "label" | "release")
                || matches!((command, sub), ("issue", "develop") | ("run", "download"))
        }
        'p' => {
            matches!(command, "api" | "auth")
                || matches!(
                    (command, sub),
                    ("codespace", "cp")
                        | ("issue" | "pr" | "repo", "create")
                        | ("release" | "run", "download")
                )
        }
        'r' => {
            !matches!(command, "browse" | "codespace")
                && !matches!(
                    (command, sub),
                    ("gist", "view") | ("pr", "merge" | "review")
                )
        }
        's' => {
            !matches!(command, "alias" | "browse" | "extension")
                && !matches!((command, sub), ("codespace", "create") | ("pr", "merge"))
        }
        't' => command != "auth",
        'u' => command != "secret" && (command, sub) != ("repo", "set-default"),
        'v' => matches!(command, "secret" | "variable"),
        'w' => (command, sub) == ("run", "list"),
        _ => false,
    }
}

fn is_built_in(command: &str) -> bool {
    NAMELESS_COMMANDS.contains(&command)
        || matches!(
            command,
            "api" | "discussion" | "extension" | "gist" | "issue" | "pr" | "skill"
        )
}

/// A command line as gh reads it.
#[derive(Debug, Default)]
struct Line<'a> {
    /// The command, its subcommand and their arguments, without flags.
    /// gh's aliases of its commands are resolved.
    words: Vec<&'a str>,
    /// Each flag, by its long name or letter, and its value if it has one.
    flags: Vec<(&'a str, Option<&'a str>)>,
}

impl<'a> Line<'a> {
    fn parse(args: &'a [String]) -> Self {
        let mut line = Self::default();
        let mut rest = args.iter().map(String::as_str);
        while let Some(arg) = rest.next() {
            if arg == "--" {
                rest.by_ref().for_each(|word| line.push_word(word));
            } else if let Some(flag) = arg.strip_prefix("--") {
                let (name, mut value) = match flag.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (flag, None),
                };
                if value.is_none() && long_takes_value(line.word(0), line.word(1), name) {
                    value = rest.next();
                }
                line.flags.push((name, value));
            } else if let Some(letters) = arg.strip_prefix('-').filter(|l| !l.is_empty()) {
                // One letter after another until one takes the rest, or the
                // next argument, as its value: `-wR owner/repo`, `-R=owner/repo`.
                for (at, letter) in letters.char_indices() {
                    let (name, after) = letters[at..].split_at(letter.len_utf8());
                    if short_takes_value(line.word(0), line.word(1), letter) {
                        let value = if after.is_empty() {
                            rest.next()
                        } else {
                            Some(after.strip_prefix('=').unwrap_or(after))
                        };
                        line.flags.push((name, value));
                        break;
                    }
                    line.flags.push((name, None));
                    if after.starts_with('=') {
                        break;
                    }
                }
            } else {
                line.push_word(arg);
            }
        }
        line
    }

    fn push_word(&mut self, word: &'a str) {
        let word = match self.words.len() {
            0 => canonical(word),
            1 => canonical_subcommand(self.words[0], word),
            _ => word,
        };
        self.words.push(word);
    }

    /// The word at `at`, or nothing.
    fn word(&self, at: usize) -> &'a str {
        self.words.get(at).copied().unwrap_or_default()
    }

    /// The values given for any of the flags in `names`.
    fn values(&self, names: &[&str]) -> impl DoubleEndedIterator<Item = &'a str> {
        self.flags
            .iter()
            .filter(|(name, _)| names.contains(name))
            .filter_map(|(_, value)| *value)
    }

    /// The last value given for any of the flags in `names`: gh keeps that one.
    fn value(&self, names: &[&str]) -> Option<&'a str> {
        self.values(names).next_back()
    }

    /// The arguments gh reads as a repository, or something in one, such as a
    /// pull request. An extension's may be anywhere.
    fn places(&self) -> &[&'a str] {
        let first = |rest: &'_ [&'a str]| rest.len().min(1);
        match self.words.as_slice() {
            ["api", rest @ ..]
            | ["issue", "artifact", _, rest @ ..]
            | ["agent-task", "view", rest @ ..]
            | [
                "repo",
                "archive" | "clone" | "create" | "delete" | "edit" | "fork" | "set-default"
                | "sync" | "unarchive" | "view",
                rest @ ..,
            ]
            | [
                "issue" | "pr" | "discussion" | "gist" | "extension" | "skill",
                _,
                rest @ ..,
            ] => &rest[..first(rest)],
            [command, rest @ ..] if !is_built_in(command) => rest,
            _ => &[],
        }
    }

    /// The flags that name an owner, and whether each takes a list. Owners
    /// in several of them all count.
    fn owner_flags(&self) -> Vec<(&'a str, bool)> {
        let short_o = matches!(
            self.word(0),
            "attestation" | "codespace" | "ruleset" | "secret" | "status" | "variable"
        );
        self.flags
            .iter()
            .filter_map(|(name, value)| match *name {
                "owner" => Some(((*value)?, true)),
                "org" | "target-owner" => Some(((*value)?, false)),
                "o" if short_o => Some(((*value)?, false)),
                _ => None,
            })
            .collect()
    }

    /// Whether gh reads `GH_REPO` for this command at all. These are about
    /// the account itself, or name what they mean.
    fn reads_gh_repo(&self) -> bool {
        !matches!(
            (self.word(0), self.word(1)),
            ("gist" | "org" | "search" | "status", _) | ("repo", "clone" | "create" | "list")
        )
    }
}

/// Whether `host` is github.com as gh takes it: any name under github.com,
/// such as gist.github.com, with or without a port.
fn is_github_dot_com(host: &str) -> bool {
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    host == "github.com" || (host.ends_with(".github.com") && host != "garage.github.com")
}

/// `owner` if it can be a login.
fn login(owner: &str) -> Option<String> {
    check_login(owner).ok().map(|()| owner.to_string())
}

/// The owner in a REST path, such as `repos/OWNER/REPO/pulls`.
fn api_owner(path: &str) -> Option<String> {
    let mut parts = path.trim_start_matches('/').split('/');
    match (parts.next(), parts.next()) {
        (Some("repos" | "orgs" | "users"), Some(owner)) => {
            login(owner.split(['?', '#']).next().unwrap_or_default())
        }
        _ => None,
    }
}

/// Parses a standalone URL (`https://...`, `http://...`, `ssh://...`,
/// `git://...`) or SCP-style SSH repository (`git@host:owner/repo.git`) into
/// `(host, owner)`. Prose containing `://` is rejected.
fn parse_url(spec: &str) -> Option<(&str, Option<String>)> {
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
            let owner = if host.eq_ignore_ascii_case("api.github.com") {
                api_owner(path)
            } else {
                login(path.split(['/', '?', '#']).next().unwrap_or_default())
            };
            return Some((host, owner));
        }
    }
    // SCP-style SSH URL: `git@github.com:owner/repo.git`
    let (user_host, path) = spec.split_once(':')?;
    if user_host.contains('/') || user_host.chars().any(char::is_whitespace) || !path.contains('/')
    {
        return None;
    }
    let (_, host) = user_host.rsplit_once('@')?;
    if host.is_empty() {
        return None;
    }
    let owner = path.trim_start_matches('/').split('/').next();
    Some((host, owner.and_then(login)))
}

/// Parses a repository argument (`OWNER/REPO`, `HOST/OWNER/REPO`, URL, or SCP
/// SSH spec) into `(explicit_host, owner)`.
fn parse_repo(spec: &str) -> Option<(Option<&str>, Option<String>)> {
    if let Some((host, owner)) = parse_url(spec) {
        return Some((Some(host), owner));
    }
    let parts: Vec<&str> = spec.split('/').collect();
    match parts.as_slice() {
        [owner, repo] if !repo.is_empty() => Some((None, Some(login(owner)?))),
        [host, owner, repo] if !host.is_empty() && !repo.is_empty() => {
            Some((Some(host), login(owner)))
        }
        _ => None,
    }
}

/// The distinct logins given to `--owner` and the like, in order, ignoring
/// case. `None` when one is `@me`: whichever account gh runs as.
fn owners_in(flags: &[(&str, bool)]) -> Option<Vec<String>> {
    let mut owners = Vec::new();
    for &(raw, list) in flags {
        for item in raw.split(|c| list && c == ',') {
            let item = item.trim();
            if item.eq_ignore_ascii_case("@me") {
                return None;
            }
            push_owner(&mut owners, login(item));
        }
    }
    Some(owners)
}

fn push_owner(owners: &mut Vec<String>, owner: Option<String>) {
    if let Some(owner) = owner
        && !owners.iter().any(|o| o.eq_ignore_ascii_case(&owner))
    {
        owners.push(owner);
    }
}

/// Resolves which host and (for github.com) owners a `gh` command targets,
/// from its arguments, `GH_REPO` and `GH_HOST`.
pub(crate) fn resolve_target(
    args: &[String],
    gh_repo: Option<&str>,
    gh_host: Option<&str>,
) -> TargetHost {
    let line = Line::parse(args);
    let on_github = |owners: Vec<String>| {
        if owners.is_empty() {
            TargetHost::GitHub
        } else {
            TargetHost::GitHubOwners(owners)
        }
    };
    // Where `owners` are when nothing says which host: GH_HOST's.
    let default_host = gh_host
        .map(str::trim)
        .filter(|h| !h.is_empty() && !is_github_dot_com(h));
    let here = |owners: Vec<String>| match default_host {
        Some(host) => TargetHost::Enterprise(host.to_string()),
        None => on_github(owners),
    };
    let at = |host: Option<&str>, owner: Option<String>| match host {
        Some(host) if !is_github_dot_com(host) => TargetHost::Enterprise(host.to_string()),
        Some(_) => on_github(owner.into_iter().collect()),
        None => here(owner.into_iter().collect()),
    };

    let mut host_flags = vec!["hostname"];
    if line.word(0) == "auth" {
        host_flags.push("h");
    }
    if let Some(host) = line.value(&host_flags).filter(|h| !h.is_empty())
        && !is_github_dot_com(host)
    {
        return TargetHost::Enterprise(host.to_string());
    }

    let owners = owners_in(&line.owner_flags());
    let named = owners.clone().unwrap_or_default();

    let urls = line
        .places()
        .iter()
        .copied()
        .chain(line.value(&["resource"]));
    for (host, owner) in urls.filter_map(parse_url) {
        // `gh repo fork <url> --org acme` writes to acme.
        if is_github_dot_com(host) && !named.is_empty() {
            return on_github(named);
        }
        if owner.is_some() || !is_github_dot_com(host) {
            return at(Some(host), owner);
        }
    }

    // `gh search` takes several repositories; anything else takes one. One
    // without an owner belongs to `--owner`, as in `gh project link`.
    if line.word(0) == "search" {
        let mut owners = named.clone();
        for spec in line.values(&["repo", "R"]).flat_map(|v| v.split(',')) {
            if let Some((host, owner)) = parse_repo(spec.trim()) {
                if let Some(host) = host.filter(|h| !is_github_dot_com(h)) {
                    return TargetHost::Enterprise(host.to_string());
                }
                push_owner(&mut owners, owner);
            }
        }
        if !owners.is_empty() {
            return here(owners);
        }
    } else if let Some(spec) = line.value(&["repo", "R"]) {
        return match parse_repo(spec) {
            Some((host, owner)) => at(host, owner),
            None => here(named),
        };
    }

    if owners.is_none() || !named.is_empty() {
        return here(named);
    }

    let place = line.places().first().copied();
    let found = match (line.word(0), line.word(1), place) {
        ("repo", ..) | ("extension" | "skill", "install", _) | ("skill", "preview", _)
            if place.is_some() =>
        {
            place.and_then(parse_repo)
        }
        ("repo", "list", _) => login(line.word(2)).map(|owner| (None, Some(owner))),
        ("api", _, Some(path)) => api_owner(path).map(|owner| (None, Some(owner))),
        _ => None,
    };
    if let Some((host, owner)) = found {
        return at(host, owner);
    }

    if let Some((host, owner)) = gh_repo
        .filter(|_| line.reads_gh_repo())
        .and_then(parse_repo)
    {
        return at(host, owner);
    }
    here(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    /// The single owner a gh command names on github.com, if it names exactly one.
    fn named_owner(args: &[String], gh_repo: Option<&str>) -> Option<String> {
        match resolve_target(args, gh_repo, None) {
            TargetHost::GitHubOwners(mut owners) if owners.len() == 1 => owners.pop(),
            TargetHost::GitHubOwners(_) | TargetHost::GitHub | TargetHost::Enterprise(_) => None,
        }
    }

    /// All owners a gh command names on github.com.
    fn named_owners(args: &[String], gh_repo: Option<&str>) -> Vec<String> {
        match resolve_target(args, gh_repo, None) {
            TargetHost::GitHubOwners(owners) => owners,
            TargetHost::GitHub | TargetHost::Enterprise(_) => Vec::new(),
        }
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

    /// Where one gh command goes: the arguments, `GH_REPO`, `GH_HOST`, and
    /// the owners it names on github.com or the Enterprise host, as
    /// `host:<name>`. Nothing named is the empty string.
    #[test]
    fn a_command_goes_where_gh_takes_it() {
        let cases: &[(&[&str], &str, &str, &str)] = &[
            // What the command names counts before GH_REPO, which gh uses only
            // for a command that names no repository.
            (&["pr", "list"], "acme/web", "", "acme"),
            (
                &["api", "repos/{owner}/{repo}/pulls"],
                "acme/web",
                "",
                "acme",
            ),
            (&["pr", "list", "-R", "beta/app"], "acme/web", "", "beta"),
            (
                &["pr", "view", "https://github.com/beta/app/pull/1"],
                "acme/web",
                "",
                "beta",
            ),
            (&["repo", "view", "beta/app"], "acme/web", "", "beta"),
            (&["api", "repos/beta/app/pulls"], "acme/web", "", "beta"),
            (&["secret", "list", "--org", "beta"], "acme/web", "", "beta"),
            (&["project", "list", "--owner", "@me"], "acme/web", "", ""),
            // A pull request's URL names its repository, whatever -R says.
            (
                &[
                    "pr",
                    "view",
                    "https://github.com/beta/app/pull/1",
                    "-R",
                    "acme/web",
                ],
                "",
                "",
                "beta",
            ),
            // Every spelling of a flag and its value.
            (&["pr", "list", "-R=acme/web"], "", "", "acme"),
            (&["pr", "view", "-wR", "acme/web", "1"], "", "", "acme"),
            (&["pr", "view", "-wRacme/web", "1"], "", "", "acme"),
            (&["secret", "list", "-o=acme"], "", "", "acme"),
            // A flag's value is not the repository.
            (&["repo", "create", "-d", "a/b", "acme/web"], "", "", "acme"),
            (
                &[
                    "repo",
                    "create",
                    "--homepage",
                    "https://example.com",
                    "acme/web",
                ],
                "",
                "",
                "acme",
            ),
            (
                &["repo", "edit", "-h", "https://example.com", "acme/web"],
                "",
                "",
                "acme",
            ),
            (&["repo", "clone", "-u", "up", "acme/web"], "", "", "acme"),
            (&["api", "-p", "corsair", "repos/acme/web"], "", "", "acme"),
            (
                &[
                    "pr",
                    "comment",
                    "--attach",
                    "https://example.com/a.png",
                    "1",
                ],
                "",
                "",
                "",
            ),
            // Nor is a flag that takes none followed by one.
            (
                &[
                    "pr",
                    "review",
                    "--comment",
                    "https://github.com/acme/web/pull/3",
                    "-b",
                    "hi",
                ],
                "",
                "",
                "acme",
            ),
            (
                &["pr", "checkout", "-f", "https://github.com/acme/web/pull/3"],
                "",
                "",
                "acme",
            ),
            (
                &["pr", "merge", "-m", "https://github.com/acme/web/pull/3"],
                "",
                "",
                "acme",
            ),
            (
                &["gist", "view", "-r", "https://gist.github.com/acme/0a1b2c"],
                "",
                "",
                "acme",
            ),
            // Text that holds a URL names nothing.
            (
                &["search", "issues", "https://example.com/broken"],
                "",
                "",
                "",
            ),
            (
                &["search", "code", "https://github.com/acme/web"],
                "",
                "",
                "",
            ),
            (
                &[
                    "repo",
                    "autolink",
                    "create",
                    "T-",
                    "https://jira.example.com/<num>",
                ],
                "",
                "",
                "",
            ),
            (
                &[
                    "issue",
                    "artifact",
                    "create",
                    "12",
                    "https://example.com/doc",
                ],
                "",
                "",
                "",
            ),
            (
                &["codespace", "ssh", "--", "curl", "https://example.com"],
                "",
                "",
                "",
            ),
            (
                &[
                    "repo",
                    "clone",
                    "acme/web",
                    "--",
                    "-c",
                    "http.proxy=https://example.com",
                ],
                "",
                "",
                "acme",
            ),
            // github.com's other names are github.com, as for gh.
            (
                &["gist", "clone", "https://gist.github.com/acme/0a1b2c"],
                "",
                "",
                "acme",
            ),
            (
                &["pr", "view", "https://www.github.com/acme/web/pull/1"],
                "",
                "",
                "acme",
            ),
            (
                &["repo", "clone", "ssh://git@ssh.github.com:443/acme/web.git"],
                "",
                "",
                "acme",
            ),
            (
                &["repo", "clone", "git@github.com:acme/web.git"],
                "",
                "",
                "acme",
            ),
            (
                &["repo", "view", "https://notgithub.com/acme/web"],
                "",
                "",
                "host:notgithub.com",
            ),
            // Organization commands, and several owners.
            (&["cs", "list", "-o", "acme"], "", "", "acme"),
            (&["at", "verify", "f", "-o", "acme"], "", "", "acme"),
            (
                &["search", "prs", "--repo", "acme/web,beta/app"],
                "",
                "",
                "acme beta",
            ),
            (
                &["search", "prs", "-R", "acme/web", "-R", "beta/app"],
                "",
                "",
                "acme beta",
            ),
            (
                &[
                    "project",
                    "copy",
                    "1",
                    "--owner",
                    "acme",
                    "--target-owner",
                    "beta",
                ],
                "",
                "",
                "acme beta",
            ),
            (
                &["repo", "fork", "beta/app", "--org", "acme"],
                "",
                "",
                "acme",
            ),
            (&["extension", "install", "acme/gh-tool"], "", "", "acme"),
            (
                &["skill", "install", "acme/skills", "review"],
                "",
                "",
                "acme",
            ),
            // GH_REPO says nothing about a command on the account itself.
            (&["repo", "create", "my-app"], "acme/web", "", ""),
            (&["gist", "list"], "acme/web", "", ""),
            // Hosts.
            (
                &["repo", "view", "github.com/acme/web"],
                "",
                "ghe.example.com",
                "acme",
            ),
            (
                &["pr", "list"],
                "ghe.example.com/acme/web",
                "",
                "host:ghe.example.com",
            ),
            (
                &["pr", "list"],
                "",
                "ghe.example.com",
                "host:ghe.example.com",
            ),
            (&["pr", "list"], "", "github.com", ""),
            (
                &["api", "user", "--hostname", "ghe.example.com"],
                "acme/web",
                "",
                "host:ghe.example.com",
            ),
            (
                &["pr", "view", "https://github.com/acme/web/pull/1"],
                "",
                "ghe.example.com",
                "acme",
            ),
            // An extension's arguments are its own; a URL still says where.
            (
                &["dash", "--thing", "https://github.com/acme/web"],
                "",
                "",
                "acme",
            ),
        ];
        let set = |v: &'static str| (!v.is_empty()).then_some(v);
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(words, gh_repo, gh_host, expected)| {
                let words: Vec<String> = words.iter().map(ToString::to_string).collect();
                let got = match resolve_target(&words, set(gh_repo), set(gh_host)) {
                    TargetHost::GitHubOwners(owners) => owners.join(" "),
                    TargetHost::GitHub => String::new(),
                    TargetHost::Enterprise(host) => format!("host:{host}"),
                };
                (got != *expected).then(|| {
                    format!(
                        "{words:?} GH_REPO={gh_repo} GH_HOST={gh_host}: {got:?}, not {expected:?}"
                    )
                })
            })
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The table is searched by halves.
    #[test]
    fn the_flags_that_take_a_value_are_sorted() {
        assert!(VALUE_FLAGS.is_sorted());
    }
}
