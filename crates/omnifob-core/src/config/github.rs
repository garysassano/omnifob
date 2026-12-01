//! The keys of the `github` integration.

use serde::Deserialize;

/// One GitHub account, whose token gh, git and other tools get.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GitHubConfig {
    /// The GitHub account this integration signs in as: its username, as
    /// git's `credential.https://github.com.username` names it. A token for
    /// another account is refused, and git and gh pick the integration by it.
    pub username: String,
    /// How `fob login` signs in: with a pasted token (the default), or
    /// through a private GitHub App of your own, which `fob login` creates
    /// on your account the first time, with tokens that last eight hours
    /// and renew.
    #[serde(default)]
    pub sign_in: GitHubSignIn,
    /// The kind of token `fob login` asks you to create when it signs in
    /// without an OAuth app: fine-grained (the default) or classic.
    #[serde(default)]
    pub token: GitHubTokenKind,
    /// The account or organisation a fine-grained token is for; by default
    /// your own account.
    #[serde(default)]
    pub owner: Option<String>,
    /// The client ID of the OAuth app `fob login` signs in through, with
    /// GitHub's device flow. Without it, `fob login` takes a pasted token.
    #[serde(default)]
    pub client_id: Option<String>,
    /// The browser in `[browsers]` that this integration's sign-ins and
    /// consoles open in; by default the system's.
    #[serde(default)]
    pub browser: Option<String>,
}

/// How a `github` integration signs in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GitHubSignIn {
    /// A pasted personal access token, or the device flow with `client_id`.
    #[default]
    Token,
    /// A private GitHub App created on your account, whose user tokens
    /// last eight hours and renew; it reaches only your account's
    /// repositories.
    App,
}

/// The personal access token `fob login` asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GitHubTokenKind {
    /// Limited to one owner, chosen repositories and permissions, and
    /// expiring.
    #[default]
    FineGrained,
    /// Every repository the account reaches, by scope; for repositories
    /// where you are an outside collaborator, which fine-grained tokens
    /// cannot reach.
    Classic,
}

impl GitHubConfig {
    pub(super) fn validate(&self) -> Result<(), String> {
        check_login(&self.username).map_err(|e| format!("username: {e}"))?;
        if let Some(owner) = &self.owner {
            check_login(owner).map_err(|e| format!("owner: {e}"))?;
            if self.token == GitHubTokenKind::Classic {
                return Err(
                    "owner applies to fine-grained tokens; a classic token reaches every owner"
                        .to_string(),
                );
            }
        }
        if self.sign_in == GitHubSignIn::App {
            for (set, key) in [
                (self.client_id.is_some(), "client_id"),
                (self.owner.is_some(), "owner"),
                (self.token != GitHubTokenKind::default(), "token"),
            ] {
                if set {
                    return Err(format!(
                        "{key} belongs to sign_in = \"token\"; sign_in = \"app\" signs in through the app fob creates"
                    ));
                }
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

/// Fails unless `login` is shaped like a GitHub login: letters, digits and
/// hyphens, at most 39 characters, not starting with a hyphen. An
/// Enterprise Managed User's login adds `_<shortcode>`.
pub fn check_login(login: &str) -> Result<(), String> {
    let (name, shortcode) = match login.rsplit_once('_') {
        Some((name, code)) => (name, Some(code)),
        None => (login, None),
    };
    let word = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if login.len() > 39 + 1 + 39 || !word(name) || shortcode.is_some_and(|c| !word(c)) {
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
        assert!(github("owner = \"acme\"\ntoken = \"fine-grained\"").is_ok());
        assert!(github("token = \"classic\"").is_ok());
        assert!(github("sign_in = \"app\"").is_ok());
        let error = github("sign_in = \"app\"\nowner = \"acme\"").unwrap_err();
        assert!(
            error.contains("owner belongs to sign_in = \"token\""),
            "{error}"
        );
        let error = github("owner = \"acme\"\ntoken = \"classic\"").unwrap_err();
        assert!(
            error.contains("owner applies to fine-grained tokens"),
            "{error}"
        );
        let error = github("token = \"oauth\"").unwrap_err();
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
        assert!(check_login("a.b").is_err());
    }
}
