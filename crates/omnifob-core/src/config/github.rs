//! The keys of the `github` integration.

use serde::{Deserialize, Serialize};

/// One GitHub account, whose token gh, git and other tools get.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GitHubConfig {
    /// The GitHub account this integration signs in as: its username, as
    /// git's `credential.https://github.com.username` names it. A token for
    /// another account is refused, and git and gh pick the integration by it.
    pub username: String,
    /// How `fob login` signs in: through an OAuth app (the default;
    /// `oauth_app`), or with a pasted personal access token.
    #[serde(default)]
    pub sign_in: GitHubSignIn,
    /// The OAuth app `fob login` signs in through with GitHub's device flow
    /// (`sign_in = "oauth"`): GitHub CLI's (the default), Git Credential
    /// Manager's, or one registered on this account (`own`, with
    /// `client_id`).
    #[serde(default)]
    pub oauth_app: Option<GitHubOauthApp>,
    /// The client ID of the OAuth app registered on this account; requires
    /// `oauth_app = "own"`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// With `sign_in = "token"`, the kind of token `fob login` asks you to
    /// create: classic (the default) or fine-grained.
    #[serde(default)]
    pub token: Option<GitHubTokenKind>,
    /// The account or organisation a fine-grained token is for; by default
    /// your own account.
    #[serde(default)]
    pub owner: Option<String>,
    /// OAuth scopes the token gets besides the ones fob always asks for
    /// (`repo`, `read:org`, `gist` and `workflow`), such as `user`, which
    /// managing star Lists needs. With `sign_in = "oauth"` the device flow
    /// asks for them, and a stored sign-in without them is not kept; with a
    /// classic token they come ticked on the page. Fine-grained tokens have
    /// permissions instead.
    #[serde(default)]
    pub extra_scopes: Vec<String>,
    /// With `sign_in = "oauth"`, ask for a token that expires after eight
    /// hours and renews with a rotating refresh token (the `offline_access`
    /// scope), as GitHub CLI does by default since 2.108. Takes effect at
    /// the next `fob login`.
    #[serde(default)]
    pub expiring_tokens: bool,
    /// The browser in `[browsers]` that this integration's sign-ins and
    /// consoles open in; by default the system's.
    #[serde(default)]
    pub browser: Option<String>,
}

/// How a `github` integration signs in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GitHubSignIn {
    /// GitHub's device flow through an OAuth app (`oauth_app`); its tokens
    /// reach every repository the account can.
    #[default]
    Oauth,
    /// A personal access token you create on GitHub and paste: classic by
    /// default (`token`).
    Token,
}

impl GitHubSignIn {
    /// The value as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            GitHubSignIn::Oauth => "oauth",
            GitHubSignIn::Token => "token",
        }
    }
}

/// The OAuth app a `sign_in = "oauth"` integration signs in through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GitHubOauthApp {
    /// GitHub CLI's public app, which `gh auth login` uses: nothing to
    /// register, and organisations that restrict OAuth apps often approve
    /// it already. GitHub shows the sign-in as GitHub CLI's.
    #[default]
    GithubCli,
    /// Git Credential Manager's public app. GitHub shows the sign-in as
    /// Git Credential Manager's.
    GitCredentialManager,
    /// An app registered on this account (`client_id`); the first
    /// `fob login` without one walks you through registering it.
    Own,
}

impl GitHubOauthApp {
    /// The value as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            GitHubOauthApp::GithubCli => "github-cli",
            GitHubOauthApp::GitCredentialManager => "git-credential-manager",
            GitHubOauthApp::Own => "own",
        }
    }
}

/// The personal access token `fob login` asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GitHubTokenKind {
    /// Every repository the account reaches, by scope, including other
    /// people's that it contributes to.
    #[default]
    Classic,
    /// Limited to one owner, chosen repositories and permissions, and
    /// expiring; it cannot contribute to other people's repositories.
    FineGrained,
}

impl GitHubConfig {
    /// The kind of token a `sign_in = "token"` integration asks for.
    pub fn token_kind(&self) -> GitHubTokenKind {
        self.token.unwrap_or_default()
    }

    /// The OAuth app a `sign_in = "oauth"` integration signs in through;
    /// defaults to GitHub CLI's.
    pub fn oauth_app(&self) -> GitHubOauthApp {
        self.oauth_app.unwrap_or_default()
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        check_login(&self.username).map_err(|e| format!("username: {e}"))?;
        if let Some(owner) = &self.owner {
            check_login(owner).map_err(|e| format!("owner: {e}"))?;
        }
        let set = [
            ("oauth_app", self.oauth_app.is_some(), GitHubSignIn::Oauth),
            ("client_id", self.client_id.is_some(), GitHubSignIn::Oauth),
            ("token", self.token.is_some(), GitHubSignIn::Token),
            ("owner", self.owner.is_some(), GitHubSignIn::Token),
        ];
        for (key, present, belongs) in set {
            if present && belongs != self.sign_in {
                let hint = match belongs {
                    GitHubSignIn::Token => " (add sign_in = \"token\" to paste a token)",
                    _ => "",
                };
                return Err(format!(
                    "{key} belongs to sign_in = \"{}\", not \"{}\"{hint}",
                    belongs.as_str(),
                    self.sign_in.as_str()
                ));
            }
        }
        if self.client_id.is_some() {
            match self.oauth_app {
                Some(GitHubOauthApp::Own) => {}
                Some(app) => {
                    return Err(format!(
                        "client_id belongs to oauth_app = \"own\", not \"{}\", whose client ID fob knows",
                        app.as_str()
                    ));
                }
                None => {
                    return Err(
                        "client_id requires oauth_app = \"own\"; omit both to use GitHub CLI's app"
                            .to_string(),
                    );
                }
            }
        }
        if self.owner.is_some() && self.token_kind() == GitHubTokenKind::Classic {
            return Err(
                "owner applies to fine-grained tokens (token = \"fine-grained\"); a classic token reaches every owner"
                    .to_string(),
            );
        }
        if self.expiring_tokens && self.sign_in != GitHubSignIn::Oauth {
            return Err(
                "expiring_tokens applies to OAuth sign-ins (sign_in = \"oauth\"); a pasted token expires as it was created"
                    .to_string(),
            );
        }
        if !self.extra_scopes.is_empty() && self.token_kind() == GitHubTokenKind::FineGrained {
            return Err(
                "extra_scopes applies to OAuth sign-ins and classic tokens; a fine-grained token has permissions instead"
                    .to_string(),
            );
        }
        for scope in &self.extra_scopes {
            if !OAUTH_SCOPES.iter().any(|(name, _)| name == scope) {
                return Err(format!(
                    "extra_scopes: '{scope}' is not a GitHub OAuth scope (such as user, project or delete_repo)"
                ));
            }
        }
        if let Some(id) = &self.client_id
            && (id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'))
        {
            return Err(format!(
                "client_id: '{id}' is not an OAuth app's client ID (letters, digits, . _ -)"
            ));
        }
        Ok(())
    }
}

/// GitHub's OAuth scopes, each with the scope that includes it, from
/// "Scopes for OAuth apps" (December 2026). GitHub stores a token's scopes
/// normalized, dropping one that another requested scope includes, so a
/// token asked for `user:email` and `user` reports only `user`.
/// `offline_access` is left out: it changes the kind of token rather than
/// what it may do, and GitHub does not report it.
pub const OAUTH_SCOPES: &[(&str, Option<&str>)] = &[
    ("repo", None),
    ("repo:status", Some("repo")),
    ("repo_deployment", Some("repo")),
    ("public_repo", Some("repo")),
    ("repo:invite", Some("repo")),
    ("security_events", Some("repo")),
    ("admin:repo_hook", None),
    ("write:repo_hook", Some("admin:repo_hook")),
    ("read:repo_hook", Some("write:repo_hook")),
    ("admin:org", None),
    ("write:org", Some("admin:org")),
    ("read:org", Some("write:org")),
    ("admin:public_key", None),
    ("write:public_key", Some("admin:public_key")),
    ("read:public_key", Some("write:public_key")),
    // Documented on the SSH signing keys REST endpoints.
    ("admin:ssh_signing_key", None),
    ("write:ssh_signing_key", Some("admin:ssh_signing_key")),
    ("read:ssh_signing_key", Some("write:ssh_signing_key")),
    ("admin:org_hook", None),
    ("gist", None),
    ("notifications", None),
    ("user", None),
    ("read:user", Some("user")),
    ("user:email", Some("user")),
    ("user:follow", Some("user")),
    ("project", None),
    ("read:project", Some("project")),
    ("delete_repo", None),
    ("write:packages", None),
    ("read:packages", None),
    ("delete:packages", None),
    ("admin:gpg_key", None),
    ("write:gpg_key", Some("admin:gpg_key")),
    ("read:gpg_key", Some("write:gpg_key")),
    ("codespace", None),
    ("workflow", None),
    ("read:audit_log", None),
];

/// Whether a token GitHub reports `granted` for may do what `wanted`
/// allows: it has that scope or one that includes it.
pub fn scope_granted(granted: &[String], wanted: &str) -> bool {
    let mut scope = Some(wanted);
    while let Some(name) = scope {
        if granted.iter().any(|g| g == name) {
            return true;
        }
        scope = OAUTH_SCOPES
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, parent)| *parent);
    }
    false
}

/// Fails unless `login` is shaped like a GitHub login: letters, digits and
/// single hyphens, at most 39 characters, not starting or ending with a
/// hyphen. An Enterprise Managed User's login adds `_<shortcode>`.
pub fn check_login(login: &str) -> Result<(), String> {
    let (name, shortcode) = match login.rsplit_once('_') {
        Some((name, code)) => (name, Some(code)),
        None => (login, None),
    };
    let word = |s: &str| {
        !s.is_empty()
            && s.len() <= 39
            && !s.starts_with('-')
            && !s.ends_with('-')
            && !s.contains("--")
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !word(name) || shortcode.is_some_and(|c| !word(c)) {
        return Err(format!(
            "'{login}' is not a GitHub login (letters, digits and hyphens, as in your profile's URL)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::config::*;

    #[test]
    fn github_keys_are_checked() {
        let github = |extra: &str| {
            Config::parse(&format!(
                "[integrations.g]\ntype = \"github\"\nusername = \"octocat\"\n{extra}\n"
            ))
            .map_err(|e| format!("{e:#}"))
        };
        let named = |username: &str, extra: &str| {
            Config::parse(&format!(
                "[integrations.g]\ntype = \"github\"\nusername = \"{username}\"\n{extra}\n"
            ))
            .map_err(|e| format!("{e:#}"))
        };
        assert!(named("octo-cat", "").is_ok());
        assert!(named("jdoe_acme", "").is_ok());
        for bad in ["", "-x", "a b", "a/b", "x_", "_x"] {
            let error = named(bad, "").unwrap_err();
            assert!(error.contains("username: '"), "{bad}: {error}");
        }
        let error = format!(
            "{:#}",
            Config::parse("[integrations.g]\ntype = \"github\"\n").unwrap_err()
        );
        assert!(error.contains("missing field `username`"), "{error}");
        assert!(github("oauth_app = \"own\"\nclient_id = \"Ov23liAbC.d_e-1\"").is_ok());
        assert!(github("sign_in = \"oauth\"\noauth_app = \"own\"\nclient_id = \"Ov23li\"").is_ok());
        assert!(github("sign_in = \"token\"\nowner = \"acme\"\ntoken = \"fine-grained\"").is_ok());
        assert!(github("sign_in = \"token\"\ntoken = \"classic\"").is_ok());
        assert!(github("sign_in = \"token\"").is_ok());
        let error = github("sign_in = \"app\"").unwrap_err();
        assert!(
            error.contains("`sign_in` in [integrations.g]: unknown variant, expected"),
            "{error}"
        );
        let parsed = Config::parse(
            "[integrations.g]\ntype = \"github\"\nusername = \"octocat\"\nsign_in = \"token\"\n",
        )
        .unwrap();
        let Integration::GitHub(g) = &parsed.integrations["g"] else {
            panic!()
        };
        assert_eq!(g.token_kind(), GitHubTokenKind::Classic);
        let Integration::GitHub(g) =
            &Config::parse("[integrations.g]\ntype = \"github\"\nusername = \"octocat\"\n")
                .unwrap()
                .integrations["g"]
        else {
            panic!()
        };
        assert_eq!(g.sign_in, GitHubSignIn::Oauth);
        let error = github("token = \"classic\"").unwrap_err();
        assert!(
            error.contains(
                "token belongs to sign_in = \"token\", not \"oauth\" (add sign_in = \"token\""
            ),
            "{error}"
        );
        let error = github("sign_in = \"token\"\nclient_id = \"Ov23li\"").unwrap_err();
        assert!(
            error.contains("client_id belongs to sign_in = \"oauth\", not \"token\""),
            "{error}"
        );
        for extra in ["token = \"classic\"\n", ""] {
            let error =
                github(&format!("sign_in = \"token\"\nowner = \"acme\"\n{extra}")).unwrap_err();
            assert!(
                error.contains("owner applies to fine-grained tokens"),
                "{error}"
            );
        }
        let error = github("sign_in = \"token\"\ntoken = \"oauth\"").unwrap_err();
        assert!(
            error.contains("`token` in [integrations.g]: unknown variant, expected"),
            "{error}"
        );
        let error = github("oauth_app = \"own\"\nclient_id = \"a b\"").unwrap_err();
        assert!(error.contains("is not an OAuth app's client ID"), "{error}");
        let error = github("host = \"ghe.example.com\"").unwrap_err();
        assert!(error.contains("unknown field `host`"), "{error}");
        assert!(github("extra_scopes = [\"user\", \"read:project\"]").is_ok());
        assert!(github("extra_scopes = [\"write:ssh_signing_key\"]").is_ok());
        assert!(scope_granted(
            &["admin:ssh_signing_key".into()],
            "read:ssh_signing_key"
        ));
        assert!(!scope_granted(
            &["admin:public_key".into()],
            "write:ssh_signing_key"
        ));
        assert!(github("sign_in = \"token\"\nextra_scopes = [\"user\"]").is_ok());
        let error = github("extra_scopes = [\"users\"]").unwrap_err();
        assert!(
            error.contains("extra_scopes: 'users' is not a GitHub OAuth scope"),
            "{error}"
        );
        let error = github("extra_scopes = [\"offline_access\"]").unwrap_err();
        assert!(error.contains("is not a GitHub OAuth scope"), "{error}");
        assert!(github("expiring_tokens = true").is_ok());
        let error = github("sign_in = \"token\"\nexpiring_tokens = true").unwrap_err();
        assert!(
            error.contains("expiring_tokens applies to OAuth sign-ins"),
            "{error}"
        );
        let error =
            github("sign_in = \"token\"\ntoken = \"fine-grained\"\nextra_scopes = [\"user\"]")
                .unwrap_err();
        assert!(
            error.contains("extra_scopes applies to OAuth sign-ins and classic tokens"),
            "{error}"
        );
    }

    #[test]
    fn a_scope_counts_as_granted_through_the_scope_that_includes_it() {
        let granted = ["repo", "user", "admin:org"].map(String::from);
        for wanted in [
            "repo",
            "public_repo",
            "user",
            "user:email",
            "read:user",
            "read:org",
        ] {
            assert!(scope_granted(&granted, wanted), "{wanted}");
        }
        for wanted in ["project", "read:project", "gist", "write:public_key"] {
            assert!(!scope_granted(&granted, wanted), "{wanted}");
        }
        assert!(scope_granted(&["write:org".to_string()], "read:org"));
        assert!(!scope_granted(&["read:org".to_string()], "write:org"));
        for (scope, parent) in OAUTH_SCOPES {
            if let Some(parent) = parent {
                assert!(OAUTH_SCOPES.iter().any(|(n, _)| n == parent), "{scope}");
            }
        }
    }

    #[test]
    fn the_oauth_app_defaults_to_github_clis() {
        let app = |extra: &str| {
            let parsed = Config::parse(&format!(
                "[integrations.g]\ntype = \"github\"\nusername = \"octocat\"\n{extra}\n"
            ))
            .map_err(|e| format!("{e:#}"))?;
            let Integration::GitHub(g) = &parsed.integrations["g"] else {
                panic!()
            };
            Ok::<_, String>(g.oauth_app())
        };
        assert_eq!(app(""), Ok(GitHubOauthApp::GithubCli));
        assert_eq!(
            app("oauth_app = \"github-cli\""),
            Ok(GitHubOauthApp::GithubCli)
        );
        assert_eq!(
            app("oauth_app = \"git-credential-manager\""),
            Ok(GitHubOauthApp::GitCredentialManager)
        );
        assert_eq!(app("oauth_app = \"own\""), Ok(GitHubOauthApp::Own));
        assert_eq!(
            app("oauth_app = \"own\"\nclient_id = \"Ov23li\""),
            Ok(GitHubOauthApp::Own)
        );
        let error = app("client_id = \"Ov23li\"").unwrap_err();
        assert!(
            error.contains("client_id requires oauth_app = \"own\""),
            "{error}"
        );
        let error = app("oauth_app = \"github-cli\"\nclient_id = \"Ov23li\"").unwrap_err();
        assert!(
            error.contains("client_id belongs to oauth_app = \"own\", not \"github-cli\""),
            "{error}"
        );
        let error = app("sign_in = \"token\"\noauth_app = \"github-cli\"").unwrap_err();
        assert!(
            error.contains("oauth_app belongs to sign_in = \"oauth\", not \"token\""),
            "{error}"
        );
        let error = app("oauth_app = \"gh\"").unwrap_err();
        assert!(
            error.contains("`oauth_app` in [integrations.g]: unknown variant, expected"),
            "{error}"
        );
    }

    #[test]
    fn logins_are_shaped_like_githubs() {
        assert!(check_login("a").is_ok());
        assert!(check_login("octocat").is_ok());
        assert!(check_login("Octo-Cat-2").is_ok());
        assert!(check_login("mona_octo").is_ok());
        assert!(check_login(&"a".repeat(39)).is_ok());
        for bad in ["", "-octo", "octo-", "octo--cat", "a.b", &"a".repeat(40)] {
            assert!(check_login(bad).is_err(), "{bad:?}");
        }
    }
}
