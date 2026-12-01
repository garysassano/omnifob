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
    /// How `fob login` signs in: through an OAuth app you registered (the
    /// default; `client_id`), with a pasted personal access token, or
    /// through a private GitHub App of your own that `fob login` creates.
    #[serde(default)]
    pub sign_in: GitHubSignIn,
    /// The client ID of the OAuth app `fob login` signs in through, with
    /// GitHub's device flow (`sign_in = "oauth"`), registered on this account.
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
    /// GitHub's device flow through an OAuth app you registered once
    /// (`client_id`); its tokens reach every repository the account can.
    #[default]
    Oauth,
    /// A personal access token you create on GitHub and paste: classic by
    /// default (`token`).
    Token,
    /// A private GitHub App created on your account, whose user tokens
    /// last eight hours and renew; it reaches only your account's
    /// repositories, so it cannot contribute to other people's.
    App,
}

impl GitHubSignIn {
    /// The value as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            GitHubSignIn::Oauth => "oauth",
            GitHubSignIn::Token => "token",
            GitHubSignIn::App => "app",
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

    pub(super) fn validate(&self) -> Result<(), String> {
        check_login(&self.username).map_err(|e| format!("username: {e}"))?;
        if let Some(owner) = &self.owner {
            check_login(owner).map_err(|e| format!("owner: {e}"))?;
        }
        let set = [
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
        if self.owner.is_some() && self.token_kind() == GitHubTokenKind::Classic {
            return Err(
                "owner applies to fine-grained tokens (token = \"fine-grained\"); a classic token reaches every owner"
                    .to_string(),
            );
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
        assert!(github("client_id = \"Ov23liAbC.d_e-1\"").is_ok());
        assert!(github("sign_in = \"oauth\"\nclient_id = \"Ov23li\"").is_ok());
        assert!(github("sign_in = \"token\"\nowner = \"acme\"\ntoken = \"fine-grained\"").is_ok());
        assert!(github("sign_in = \"token\"\ntoken = \"classic\"").is_ok());
        assert!(github("sign_in = \"token\"").is_ok());
        assert!(github("sign_in = \"app\"").is_ok());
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
        let error = github("sign_in = \"app\"\nowner = \"acme\"").unwrap_err();
        assert!(
            error.contains("owner belongs to sign_in = \"token\", not \"app\""),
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
        assert!(error.contains("unknown variant `oauth`"), "{error}");
        let error = github("client_id = \"a b\"").unwrap_err();
        assert!(error.contains("is not an OAuth app's client ID"), "{error}");
        let error = github("host = \"ghe.example.com\"").unwrap_err();
        assert!(error.contains("unknown field `host`"), "{error}");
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
