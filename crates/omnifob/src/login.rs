//! `fob login` and `fob logout`: signing in to an integration and out again.

use std::io::Read;

use anyhow::{Context, bail};
use dialoguer::console::Term;
use omnifob_core::config::CloudflareTokenType;
use omnifob_core::config::{GitHubSignIn, GitHubTokenKind};
use omnifob_core::history::{self, History};
use omnifob_core::providers::{self, aws, azure, cloudflare, gcp, github, token};
use omnifob_core::{Error, Integration, paths};

use crate::{App, agent, clipboard, interactive};

/// How `fob login` hands over the pages it needs opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkMode {
    /// Opened in the browser on this machine.
    Open,
    /// Printed for the person to open themselves.
    Show,
}

/// The person's answer for this run, asked at the first page.
static LINK_MODE: std::sync::OnceLock<LinkMode> = std::sync::OnceLock::new();

/// How to hand over a page: printed with --no-browser or where no browser
/// can open here (SSH, a container, no display), opened for agents and
/// scripts otherwise, and as the person picks, once per run, at a terminal;
/// the menu stays on screen with its answer marked.
fn link_mode(no_browser: bool) -> anyhow::Result<LinkMode> {
    if no_browser || omnifob_core::oauth::browser_is_elsewhere() {
        return Ok(LinkMode::Show);
    }
    if !interactive() {
        return Ok(LinkMode::Open);
    }
    if let Some(&mode) = LINK_MODE.get() {
        return Ok(mode);
    }
    const PROMPT: &str = "Sign-in pages";
    const CHOICES: [&str; 2] = ["Open in my browser", "Show me the links"];
    let picked = dialoguer::Select::new()
        .with_prompt(PROMPT)
        .items(CHOICES)
        .default(0)
        .report(false)
        .interact_on_opt(&Term::stderr())?
        .context("sign-in cancelled")?;
    // dialoguer clears the menu once answered; draw it again as it was,
    // marker on the answer, so nothing on screen disappears.
    eprintln!("{PROMPT}:");
    for (i, choice) in CHOICES.iter().enumerate() {
        eprintln!("{} {choice}", if i == picked { ">" } else { " " });
    }
    eprintln!();
    let mode = if picked == 1 {
        LinkMode::Show
    } else {
        LinkMode::Open
    };
    let _ = LINK_MODE.set(mode);
    Ok(mode)
}

/// A device sign-in's code, bold yellow at a terminal.
fn code_style(code: &str) -> dialoguer::console::StyledObject<&str> {
    dialoguer::console::style(code).bold().yellow()
}

/// A hint, dim at a terminal.
fn hint(text: &str) -> dialoguer::console::StyledObject<&str> {
    dialoguer::console::style(text).dim()
}

impl App {
    /// The integration `fob login` or `fob logout` acts on: the one named, or
    /// one picked from a list when none is named and someone can answer. The
    /// list puts the integrations whose profiles were used most recently first.
    pub(crate) fn pick_integration(
        &self,
        name: Option<&str>,
        command: &str,
    ) -> anyhow::Result<String> {
        if let Some(name) = name {
            return Ok(name.to_string());
        }
        let mut names: Vec<&str> = self
            .config
            .integrations
            .keys()
            .map(String::as_str)
            .collect();
        if names.is_empty() {
            bail!(
                "no integrations configured in {}",
                omnifob_core::paths::config_file()?.display()
            );
        }
        if agent::active() || !interactive() {
            bail!(
                "name an integration: `fob {command} <integration>` (configured: {})",
                names.join(", ")
            );
        }
        let history = History::load(&history::file()?);
        let last_used = |name: &str| {
            self.cache
                .all()
                .filter(|p| p.integration == name)
                .filter_map(|p| history.used.get(&p.id))
                .max()
                .copied()
        };
        names.sort_by_cached_key(|n| std::cmp::Reverse(last_used(n)));
        let width = names.iter().map(|n| n.len()).max().unwrap_or(0);
        let items: Vec<String> = names
            .iter()
            .map(|n| {
                let kind = self.config.integrations[*n].kind();
                let state = crate::sync::describe_sign_in(&self.config, n);
                format!("{n:width$}  {kind:17}  {state}")
                    .trim_end()
                    .to_string()
            })
            .collect();
        let picked = dialoguer::FuzzySelect::new()
            .with_prompt("Integration")
            .items(&items)
            .default(0)
            .interact_on_opt(&Term::stderr())?
            .context("no integration selected")?;
        Ok(names[picked].to_string())
    }

    pub(crate) async fn login(
        &self,
        name: &str,
        no_browser: bool,
        device_code: bool,
        token_stdin: bool,
        from_clipboard: bool,
        force: bool,
    ) -> anyhow::Result<()> {
        let integration = self.config.integration(name)?;
        if device_code
            && !matches!(
                integration,
                Integration::AwsSso(_)
                    | Integration::AwsLogin(_)
                    | Integration::Gcp(_)
                    | Integration::Azure(_)
            )
        {
            bail!(
                "--device-code only applies to AWS IAM Identity Center, AWS console sign-in, Google and Azure integrations"
            );
        }
        match integration {
            Integration::Command(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' runs a program for its credentials; it takes no token");
                }
                eprintln!(
                    "fob: '{name}' has nothing to sign in to: it runs {} whenever its credentials are needed",
                    config
                        .command
                        .first()
                        .map(String::as_str)
                        .unwrap_or_default()
                );
                return Ok(());
            }
            Integration::AwsSso(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through IAM Identity Center; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let flow = if device_code {
                    aws::sso::Flow::DeviceCode
                } else {
                    aws::sso::Flow::for_this_session()
                };
                let mode = link_mode(no_browser)?;
                aws::sso::login(name, config, flow, |prompt| {
                    match &prompt.user_code {
                        Some(_) => {
                            eprintln!("fob: approve the sign-in for '{name}' on any device");
                        }
                        None => {
                            eprintln!("fob: approve the sign-in for '{name}' in your browser");
                            eprintln!(
                                "     The browser must run on this machine; elsewhere, use --device-code."
                            );
                        }
                    }
                    self.open_or_copy(name, &prompt.url, prompt.user_code.as_deref(), mode);
                })
                .await?;
            }
            Integration::AwsLogin(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through the AWS console; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let browser_here = !device_code && !omnifob_core::oauth::browser_is_elsewhere();
                if !browser_here && !interactive() {
                    bail!("no terminal to paste the AWS code into; run `fob login {name}` in one");
                }
                let mode = if browser_here {
                    Some(link_mode(no_browser)?)
                } else {
                    None
                };
                let identity = aws::login::login(
                    name,
                    config,
                    browser_here,
                    |url| {
                        if let Some(mode) = mode {
                            eprintln!("fob: pick the console session for '{name}' in your browser");
                            eprintln!(
                                "     The browser must run on this machine; elsewhere, use --device-code."
                            );
                            self.open_or_copy(name, url, None, mode);
                        } else {
                            eprintln!(
                                "fob: open this on any device, pick the console session for '{name}', and copy the code AWS shows"
                            );
                            eprintln!("     {url}");
                        }
                    },
                    || {
                        Ok(dialoguer::Password::new()
                            .with_prompt("Code from AWS")
                            .interact_on(&Term::stderr())?)
                    },
                )
                .await?;
                eprintln!(
                    "fob: signed in to AWS as {identity}; credentials renew until the sign-in ends (12 hours by default)"
                );
            }
            Integration::Gcp(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through Google; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let browser_here = !device_code && !omnifob_core::oauth::browser_is_elsewhere();
                if !browser_here && !interactive() {
                    bail!("no terminal to paste Google's code into; run `fob login {name}` in one");
                }
                let mode = if browser_here {
                    Some(link_mode(no_browser)?)
                } else {
                    None
                };
                let email = gcp::login(
                    name,
                    config,
                    browser_here,
                    |url| {
                        if let Some(mode) = mode {
                            eprintln!("fob: approve the sign-in for '{name}' in your browser");
                            eprintln!(
                                "     The browser must run on this machine; elsewhere, use --device-code."
                            );
                            self.open_or_copy(name, url, None, mode);
                        } else {
                            eprintln!(
                                "fob: open this on any device, approve the sign-in for '{name}', and copy the code Google shows"
                            );
                            eprintln!("     {url}");
                        }
                    },
                    || {
                        Ok(dialoguer::Password::new()
                            .with_prompt("Code from Google")
                            .interact_on(&Term::stderr())?)
                    },
                )
                .await?;
                eprintln!("fob: signed in to Google as {email}");
            }
            Integration::Azure(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through Entra ID; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let browser_here = !device_code && !omnifob_core::oauth::browser_is_elsewhere();
                let mode = link_mode(no_browser)?;
                let username = azure::login(name, config, browser_here, |prompt| {
                    match prompt.user_code {
                        Some(_) => {
                            eprintln!("fob: approve the sign-in for '{name}' on any device");
                        }
                        None => {
                            eprintln!("fob: approve the sign-in for '{name}' in your browser");
                            eprintln!(
                                "     The browser must run on this machine; elsewhere, use --device-code."
                            );
                        }
                    }
                    self.open_or_copy(name, prompt.url, prompt.user_code, mode);
                })
                .await?;
                eprintln!("fob: signed in to Entra ID as {username}");
            }
            Integration::Cloudflare(config) if config.uses_oauth() => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through the browser; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mode = link_mode(no_browser)?;
                let session = cloudflare::oauth::login(name, config, |url| {
                    eprintln!("fob: approve the sign-in for '{name}' in your browser");
                    eprintln!("     Pick the accounts, and turn on Account API Tokens Write under Sensitive scopes.");
                    self.open_or_copy(name, url, None, mode);
                })
                .await?;
                if let Some(ends) = session {
                    eprintln!(
                        "fob: Cloudflare session for '{name}' lasts until {}",
                        ends.strftime("%Y-%m-%d %H:%M UTC")
                    );
                }
            }
            Integration::Cloudflare(config) => {
                let token = if token_stdin {
                    let mut token = String::new();
                    std::io::stdin().read_to_string(&mut token)?;
                    token
                } else if from_clipboard {
                    clipboard::read_token()?
                } else {
                    if !interactive() {
                        bail!(
                            "no terminal to prompt for the token; copy it and use --from-clipboard, or pipe it to --token-stdin"
                        );
                    }
                    let mode = link_mode(no_browser)?;
                    let url = cloudflare::bootstrap_url(config);
                    eprintln!("{}", cloudflare_bootstrap_help(config.minting()));
                    self.open_or_copy(name, &url, None, mode);
                    let typed = dialoguer::Password::new()
                        .with_prompt("Paste the token, or copy it and press Enter")
                        .allow_empty_password(true)
                        .interact_on(&Term::stderr())?;
                    if typed.trim().is_empty() {
                        clipboard::read_token()?
                    } else {
                        typed
                    }
                };
                if let Some(expires_at) = cloudflare::login(name, config, &token).await? {
                    eprintln!(
                        "fob: Cloudflare session for '{name}' lasts until {} (the bootstrap token expires then)",
                        expires_at.strftime("%Y-%m-%d %H:%M UTC")
                    );
                }
            }
            Integration::AwsIam(config) => {
                if from_clipboard {
                    bail!(
                        "'{name}' takes an access key ID and a secret access key, more than the clipboard holds; pipe both to --token-stdin"
                    );
                }
                let (key_id, secret) = if token_stdin {
                    // Two words: the access key ID, then the secret.
                    let mut text = String::new();
                    std::io::stdin().read_to_string(&mut text)?;
                    let mut words = text.split_whitespace();
                    match (words.next(), words.next(), words.next()) {
                        (Some(id), Some(secret), None) => (id.to_string(), secret.to_string()),
                        _ => bail!(
                            "--token-stdin for '{name}' reads the access key ID and the secret access key, separated by whitespace"
                        ),
                    }
                } else {
                    if !interactive() {
                        bail!("no terminal to prompt for the access key; use --token-stdin");
                    }
                    let id: String = dialoguer::Input::new()
                        .with_prompt(format!("{name} access key ID"))
                        .interact_text_on(&Term::stderr())?;
                    let secret = dialoguer::Password::new()
                        .with_prompt(format!("{name} secret access key"))
                        .interact_on(&Term::stderr())?;
                    (id, secret)
                };
                let arn = aws::iam::login(name, config, &key_id, &secret).await?;
                eprintln!("fob: the access key belongs to {arn}; it stays in the keychain");
            }
            Integration::GitHub(config) if config.sign_in == GitHubSignIn::App => {
                if token_stdin || from_clipboard {
                    bail!(
                        "'{name}' signs in through its GitHub App in the browser; it takes no token"
                    );
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                if agent::active() {
                    bail!(
                        "'{name}' signs in through a local browser redirect, which an agent cannot complete; ask the user to run `fob login {name}`"
                    );
                }
                if omnifob_core::oauth::browser_is_elsewhere() {
                    bail!(
                        "'{name}' signs in through a local browser redirect, which cannot reach this machine over SSH or without a local browser; sign in on a machine with a browser, or use `sign_in = \"oauth\"`"
                    );
                }
                if !github::app::has_app(name)? {
                    eprintln!(
                        "fob: '{name}' signs in through a private GitHub App of your own; fob creates it on your account first"
                    );
                }
                let mode = link_mode(no_browser)?;
                let open = |url: &str| {
                    self.open_or_copy(name, url, None, mode);
                };
                let account = github::app::login(name, config, |step| match step {
                    github::app::Step::Create(url) => {
                        eprintln!("fob: check the app's details on GitHub and click Create GitHub App:");
                        open(url);
                    }
                    github::app::Step::Authorize(url) => {
                        eprintln!("fob: approve the sign-in through the app:");
                        open(url);
                    }
                    github::app::Step::Install(url) => {
                        eprintln!(
                            "fob: install the app on your account and choose its repositories; fob waits until it is installed:"
                        );
                        open(url);
                    }
                })
                .await?;
                eprintln!("fob: the token acts as {}", account.describe());
            }
            Integration::GitHub(config)
                if !token_stdin && !from_clipboard && config.sign_in == GitHubSignIn::Oauth =>
            {
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mut config = config.clone();
                let new_client_id =
                    if github::client_id(&config).is_none() && interactive() && !agent::active() {
                        let id = self.github_oauth_app(name, &config.username, no_browser)?;
                        config.client_id = Some(id.clone());
                        Some(id)
                    } else {
                        None
                    };
                let mut saved_client_id = new_client_id;
                let mode = link_mode(no_browser)?;
                let account = github::device_login(name, &config, |start| {
                    // Persist the newly entered client_id only once GitHub
                    // accepted it for the device flow.
                    if let Some(client_id) = saved_client_id.take()
                        && let Err(e) = save_github_client_id(name, &client_id)
                    {
                        eprintln!("fob: could not save client_id to config: {e:#}");
                    }
                    eprintln!(
                        "fob: approve the sign-in to '{name}' on GitHub, as {}",
                        config.username
                    );
                    self.open_or_copy(name, &start.url, Some(&start.user_code), mode);
                })
                .await?;
                eprintln!("fob: the token acts as {}", account.describe());
            }
            Integration::GitHub(config) => {
                let token = if token_stdin {
                    let mut token = String::new();
                    std::io::stdin().read_to_string(&mut token)?;
                    token
                } else if from_clipboard {
                    clipboard::read_token()?
                } else {
                    if !interactive() {
                        bail!(
                            "no terminal to prompt for the token; copy it and use --from-clipboard, or pipe it to --token-stdin"
                        );
                    }
                    let mode = link_mode(no_browser)?;
                    let url = github::new_token_url(name, config);
                    let account = format!(" as {}", config.username);
                    if config.token_kind() == GitHubTokenKind::Classic {
                        eprintln!(
                            "fob: create a classic personal access token{account} on GitHub; the page opens with the scopes gh and git need ticked. Pick its Expiration there, since the classic page takes no preset. For an organisation with SAML single sign-on, click Configure SSO next to the new token and authorize it there:"
                        );
                    } else {
                        eprintln!(
                            "fob: create a fine-grained personal access token{account} on GitHub; the page opens with its owner, a 30-day expiry and the permissions gh and git need filled in. Choose its repositories there, then Generate:"
                        );
                    }
                    self.open_or_copy(name, &url, None, mode);
                    let typed = dialoguer::Password::new()
                        .with_prompt("Paste the token, or copy it and press Enter")
                        .allow_empty_password(true)
                        .interact_on(&Term::stderr())?;
                    if typed.trim().is_empty() {
                        clipboard::read_token()?
                    } else {
                        typed
                    }
                };
                let account = github::login(name, config, &token).await?;
                eprintln!("fob: the token acts as {}", account.describe());
            }
            Integration::Token(config) => {
                let names: Vec<String> = token::secrets(config)?
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect();
                let mut values = std::collections::BTreeMap::new();
                if token_stdin || from_clipboard {
                    let flag = if token_stdin {
                        "--token-stdin"
                    } else {
                        "--from-clipboard"
                    };
                    let [only] = names.as_slice() else {
                        bail!(
                            "{flag} works for a single secret; '{name}' has {}",
                            names.len()
                        );
                    };
                    let value = if token_stdin {
                        let mut value = String::new();
                        std::io::stdin().read_to_string(&mut value)?;
                        value
                    } else {
                        clipboard::read_secret()?
                    };
                    values.insert(only.clone(), value);
                } else {
                    if !interactive() {
                        bail!(
                            "no terminal to prompt for secrets; pass a single one with --from-clipboard or --token-stdin"
                        );
                    }
                    for secret in &names {
                        let value = dialoguer::Password::new()
                            .with_prompt(format!("{name} {secret}"))
                            .interact_on(&Term::stderr())?;
                        values.insert(secret.clone(), value);
                    }
                }
                token::login(name, config, values).await?;
            }
        }
        eprintln!("fob: signed in to '{name}'");
        Ok(())
    }

    /// Gives the person `url`, a page to open, the way they chose (opened in
    /// `name`'s browser, or printed on a line of its own), then `code`, a
    /// device sign-in's, under it, put on the clipboard when the page was
    /// opened here, and a blank line to end the step. Callers ask
    /// [`link_mode`] before printing their step's title, so the question
    /// comes first.
    fn open_or_copy(&self, name: &str, url: &str, code: Option<&str>, mode: LinkMode) {
        let short = url.split('?').next().unwrap_or(url);
        let short = short.trim_start_matches("https://");
        let link = dialoguer::console::style(url).cyan();
        let mut opened = false;
        match mode {
            LinkMode::Open => match crate::browser::open(&self.config, name, url) {
                Ok(place) => {
                    opened = true;
                    let line = match place {
                        Some(place) => format!("opened {short} {place}"),
                        None => format!("opened {short}"),
                    };
                    eprintln!("     {}", hint(&line));
                    // Agents and scripts read the URL from the output.
                    if !interactive() {
                        eprintln!("     {url}");
                    }
                }
                Err(e) => {
                    eprintln!("     {}", hint(&format!("could not open a browser ({e})")));
                    eprintln!("     {link}");
                }
            },
            LinkMode::Show => eprintln!("     {link}"),
        }
        // The code goes on the clipboard wherever a person pastes it into
        // the page: one opened on their screen, also when an agent started
        // the sign-in, or a link they open themselves from this terminal
        // (over SSH, the terminal's clipboard). Scripts, and agents that
        // only relay a link, leave the clipboard alone.
        let on_clipboard = code.is_some_and(|code| {
            (interactive() || (opened && agent::active())) && clipboard::write(code).is_ok()
        });
        if let Some(code) = code {
            let note = if on_clipboard {
                format!("  {}", hint("on the clipboard: paste it there"))
            } else {
                String::new()
            };
            eprintln!("     code: {}{note}", code_style(code));
        }
        eprintln!();
    }

    /// Registers the OAuth app that `name`, a `sign_in = "oauth"` integration
    /// without `client_id`, signs in through: one of its own, on account
    /// `username`, as `sign_in = "app"` creates a GitHub App per account.
    /// GitHub shows an app's owner when someone approves it, so an app shared
    /// with another integration ties the two accounts together; one is used
    /// only when the person confirms. Saves the client ID in the
    /// integration's table of the config.
    fn github_oauth_app(
        &self,
        name: &str,
        username: &str,
        no_browser: bool,
    ) -> anyhow::Result<String> {
        let term = Term::stderr();
        let mode = link_mode(no_browser)?;
        eprintln!(
            "fob: register an OAuth app for '{name}' on GitHub, as {username} (once per account)"
        );
        eprintln!("     {}", hint("the form comes filled in; on it:"));
        eprintln!("     • untick Allow wildcard matching");
        eprintln!("     • untick Expire user access tokens");
        eprintln!("     • click Register application, then copy the Client ID");
        let url = github::new_oauth_app_url(username);
        self.open_or_copy(name, &url, None, mode);
        // Over SSH the clipboard fob reads is the remote machine's, not the
        // one the Client ID was copied on; it is pasted into the prompt.
        let clipboard_here = !clipboard::over_ssh();
        let client_id = loop {
            let typed = dialoguer::Input::<String>::new()
                .with_prompt(if clipboard_here {
                    "Client ID (Enter takes it from the clipboard)"
                } else {
                    "Client ID"
                })
                .allow_empty(clipboard_here)
                .validate_with(|id: &String| -> Result<(), &str> {
                    let id = id.trim();
                    if (clipboard_here && id.is_empty()) || is_oauth_client_id(id) {
                        Ok(())
                    } else {
                        Err("an OAuth app's client ID, such as Ov23li... (not a personal access token)")
                    }
                })
                .interact_text_on(&term)?
                .trim()
                .to_string();
            let id = if clipboard_here && typed.is_empty() {
                match clipboard::read() {
                    Ok(id) if is_oauth_client_id(&id) => {
                        eprintln!("     {}", hint(&format!("took {id} from the clipboard")));
                        id
                    }
                    Ok(_) => {
                        eprintln!(
                            "fob: the clipboard holds no client ID; click the copy button next to Client ID, or type it"
                        );
                        continue;
                    }
                    Err(e) => {
                        eprintln!("fob: {e}; type the client ID");
                        continue;
                    }
                }
            } else {
                typed
            };
            let sharing: Vec<&str> = self
                .config
                .integrations
                .iter()
                .filter(|(other, i)| {
                    other.as_str() != name
                        && matches!(i, Integration::GitHub(c) if c.client_id.as_deref() == Some(id.as_str()))
                })
                .map(|(other, _)| other.as_str())
                .collect();
            if sharing.is_empty()
                || dialoguer::Confirm::new()
                    .with_prompt(format!(
                        "'{}' already signs in through this app, and GitHub shows its owner on every sign-in, which ties the accounts together. Use it for '{name}' anyway?",
                        sharing.join("', '")
                    ))
                    .default(false)
                    .interact_on(&term)?
            {
                break id;
            }
        };
        Ok(client_id)
    }

    /// `fob login --start`: starts a device sign-in, shows where to approve
    /// it, and returns, leaving `fob login --wait` to finish it. A sign-in
    /// that still works is kept, as `fob login` keeps it, and a sign-in
    /// started earlier is forgotten then, so `--wait` does not wait on it.
    /// With `json`, what to show the person also goes to stdout as JSON.
    pub(crate) async fn login_start(
        &self,
        name: &str,
        no_browser: bool,
        force: bool,
        json: bool,
    ) -> anyhow::Result<()> {
        let integration = self.config.integration(name)?;
        if !is_two_step(integration) {
            bail!(two_step_only(name, integration));
        }
        if !force && self.keeps_sign_in(name, integration).await {
            forget_pending_login(name, integration)?;
            if json {
                let kept = serde_json::json!({ "integration": name, "status": "kept" });
                println!("{}", serde_json::to_string_pretty(&kept)?);
            }
            return Ok(());
        }
        let (url, code, expires_at) = match integration {
            Integration::AwsSso(config) => {
                let started = aws::sso::start_device_login(name, config).await?;
                (
                    started.prompt.url,
                    started.prompt.user_code.unwrap_or_default(),
                    started.expires_at,
                )
            }
            Integration::Azure(config) => {
                let started = azure::start_device_login(name, config).await?;
                (started.url, started.user_code, started.expires_at)
            }
            Integration::GitHub(config) => {
                let started = github::start_device_login(name, config).await?;
                (started.url, started.user_code, started.expires_at)
            }
            _ => unreachable!("checked above"),
        };
        let mode = link_mode(no_browser)?;
        eprintln!("fob: approve the sign-in for '{name}' on any device");
        self.open_or_copy(name, &url, Some(&code), mode);
        eprintln!(
            "fob: then run `fob login {name} --wait`, before the code expires at {}",
            expires_at.strftime("%H:%M UTC")
        );
        if json {
            let started = serde_json::json!({
                "integration": name,
                "status": "started",
                "url": url,
                "code": code,
                "expires_at": expires_at.to_string(),
                "wait": format!("fob login {name} --wait"),
            });
            println!("{}", serde_json::to_string_pretty(&started)?);
        }
        Ok(())
    }

    /// `fob login --wait`: finishes the sign-in `--start` began, once the
    /// person approves it.
    pub(crate) async fn login_wait(&self, name: &str) -> anyhow::Result<()> {
        let integration = self.config.integration(name)?;
        if !is_two_step(integration) {
            bail!(two_step_only(name, integration));
        }
        let pending = match integration {
            Integration::AwsSso(_) => aws::sso::has_pending_login(name)?,
            Integration::Azure(_) => azure::has_pending_login(name)?,
            Integration::GitHub(_) => github::has_pending_login(name)?,
            _ => unreachable!("checked above"),
        };
        // `--start` kept a sign-in that works, so there is nothing to wait
        // for; a sign-in started before it, its code expired, goes too.
        if !pending && self.keeps_sign_in(name, integration).await {
            forget_pending_login(name, integration)?;
            return Ok(());
        }
        match integration {
            Integration::AwsSso(config) => aws::sso::finish_device_login(name, config).await?,
            Integration::Azure(config) => {
                let username = azure::finish_device_login(name, config).await?;
                eprintln!("fob: signed in to Entra ID as {username}");
            }
            Integration::GitHub(config) => {
                let account = github::finish_device_login(name, config).await?;
                eprintln!("fob: the token acts as {}", account.describe());
            }
            _ => unreachable!("checked above"),
        }
        eprintln!("fob: signed in to '{name}'");
        Ok(())
    }

    /// Keeps a browser sign-in that still works instead of opening the
    /// browser again; returns whether it did.
    async fn keeps_sign_in(&self, name: &str, integration: &Integration) -> bool {
        match providers::keepable_sign_in(name, integration).await {
            Some(detail) => {
                eprintln!("fob: kept the sign-in of '{name}' ({detail}); --force signs in again");
                true
            }
            None => false,
        }
    }

    /// The Cloudflare accounts integration `name`'s profiles are in.
    pub(crate) fn cloudflare_accounts(&self, name: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .cache
            .integrations
            .get(name)
            .into_iter()
            .flat_map(|s| &s.profiles)
            .filter_map(|p| match &p.target {
                omnifob_core::Target::Cloudflare { account_id, .. } => Some(account_id.clone()),
                _ => None,
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Signs out of every configured integration, going on past one that
    /// fails and reporting the failures at the end.
    pub(crate) async fn logout_all(&mut self) -> anyhow::Result<()> {
        let names: Vec<String> = self.config.integrations.keys().cloned().collect();
        if names.is_empty() {
            bail!(
                "no integrations configured in {}",
                omnifob_core::paths::config_file()?.display()
            );
        }
        let mut failed = Vec::new();
        for name in &names {
            if let Err(e) = self.logout(name).await {
                eprintln!("fob: signing out of '{name}': {e:#}");
                failed.push(name.as_str());
            }
        }
        if !failed.is_empty() {
            bail!("could not sign out of {}", failed.join(", "));
        }
        Ok(())
    }

    pub(crate) async fn logout(&mut self, name: &str) -> anyhow::Result<()> {
        let integration = self.config.integration(name)?.clone();
        let accounts = self.cloudflare_accounts(name);
        // Signing out also ends the access omnifob handed out.
        match providers::revoke_all(name, &integration, &accounts).await {
            Ok(0) | Err(Error::NeedsLogin { .. }) => {}
            Ok(n) => eprintln!("fob: deleted {n} token(s) omnifob had minted"),
            Err(e) => eprintln!("fob: could not delete minted tokens: {e:#}"),
        }
        if let Integration::AwsSso(config) = &integration {
            match aws::sso::end_session(name, config).await {
                Ok(true) => eprintln!("fob: ended the IAM Identity Center session"),
                Ok(false) => {}
                Err(e) => eprintln!("fob: could not end the IAM Identity Center session: {e:#}"),
            }
        }
        if let Integration::Gcp(_) = &integration {
            match gcp::end_session(name).await {
                Ok(true) => eprintln!("fob: revoked the Google sign-in"),
                Ok(false) => {}
                Err(e) => eprintln!("fob: could not revoke the Google sign-in: {e:#}"),
            }
        }
        if let Integration::Cloudflare(config) = &integration {
            match cloudflare::end_session(name, config).await {
                Ok(true) if config.uses_oauth() => eprintln!("fob: revoked the browser sign-in"),
                Ok(true) => eprintln!("fob: deleted the session's bootstrap token"),
                Ok(false) | Err(Error::NeedsLogin { .. }) => {}
                Err(e) if config.uses_oauth() => {
                    eprintln!("fob: could not revoke the browser sign-in: {e:#}")
                }
                Err(e) => eprintln!("fob: could not delete the session's bootstrap token: {e:#}"),
            }
        }
        let existed = providers::logout(name, &integration)?;
        if let Some(synced) = self.cache.integrations.get(name) {
            providers::forget_credentials(&synced.profiles);
        }
        if existed {
            eprintln!("fob: signed out of '{name}'");
        } else {
            eprintln!("fob: '{name}' was not signed in");
        }
        Ok(())
    }
}

/// Whether `fob login --start` and `--wait` apply to `integration`.
pub(crate) fn is_two_step(integration: &Integration) -> bool {
    match integration {
        Integration::AwsSso(_) | Integration::Azure(_) => true,
        Integration::GitHub(c) => c.sign_in == GitHubSignIn::Oauth,
        _ => false,
    }
}

/// Forgets the device sign-in `--start` began for `name`, if any.
fn forget_pending_login(name: &str, integration: &Integration) -> anyhow::Result<()> {
    match integration {
        Integration::AwsSso(_) => aws::sso::forget_pending_login(name),
        Integration::Azure(_) => azure::forget_pending_login(name),
        Integration::GitHub(_) => github::forget_pending_login(name),
        _ => Ok(()),
    }
}

/// Why `--start` and `--wait` do not apply to integration `name`, and how
/// it signs in instead.
fn two_step_only(name: &str, integration: &Integration) -> String {
    let instead = match integration {
        Integration::AwsIam(_) => format!(
            "`fob login {name}` asks for the IAM user's access key, or reads it from --token-stdin"
        ),
        Integration::Token(_) => format!(
            "`fob login {name}` asks for the token, or reads it from --token-stdin or --from-clipboard"
        ),
        Integration::Cloudflare(c) if !c.uses_oauth() => format!(
            "`fob login {name}` asks for the bootstrap token, or reads it from --token-stdin or --from-clipboard"
        ),
        Integration::GitHub(c) if c.sign_in == GitHubSignIn::Token => format!(
            "'{name}' signs in with a pasted token (`fob login {name}`, or --token-stdin / --from-clipboard)"
        ),
        Integration::Command(_) => {
            format!("`fob login {name}` runs the integration's configured command")
        }
        Integration::AwsLogin(_) | Integration::Gcp(_) => format!(
            "`fob login {name}` signs in to '{name}' through a browser on this machine, or with --device-code through a code pasted back here"
        ),
        _ => format!("`fob login {name}` signs in to '{name}' through a browser on this machine"),
    };
    format!(
        "--start and --wait apply to device sign-ins (AWS IAM Identity Center, Azure, and GitHub with an OAuth app); {instead}"
    )
}

/// Whether `id` looks like a GitHub OAuth app client ID rather than a
/// personal access token or another secret pasted from the clipboard.
fn is_oauth_client_id(id: &str) -> bool {
    const SECRET_PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
    !id.is_empty()
        && id.len() <= 64
        && !SECRET_PREFIXES.iter().any(|p| id.starts_with(p))
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn save_github_client_id(name: &str, client_id: &str) -> anyhow::Result<()> {
    let path = paths::config_file()?;
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let text = omnifob_core::config::set_integration_key(&text, name, "client_id", client_id)?;
    crate::files::write_atomically(&path, &text)?;
    eprintln!(
        "     {}",
        hint(&format!("saved as client_id in {}", path.display()))
    );
    eprintln!();
    Ok(())
}

pub(crate) fn cloudflare_bootstrap_help(token_type: CloudflareTokenType) -> &'static str {
    match token_type {
        CloudflareTokenType::User => {
            "\
fob: omnifob needs one token that can create other tokens. In the page that opens:
     Create Token > \"Create Additional Tokens\" > Use template, name it \"omnifob bootstrap\",
     then create it and copy the token."
        }
        CloudflareTokenType::Account => {
            "\
fob: omnifob needs one token that can create other tokens. The page that opens is
     pre-filled (name \"omnifob bootstrap\", permission Account API Tokens: Edit):
     Review token > Create token > copy the token with the copy icon."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_client_id_rejects_tokens_and_long_secrets() {
        assert!(is_oauth_client_id("Ov23liAbCdEfGhIjKlMn"));
        assert!(is_oauth_client_id("0123456789abcdef0123"));
        for bad in [
            "",
            "ghp_1234567890abcdef",
            "gho_1234567890abcdef",
            "ghu_1234567890abcdef",
            "ghs_1234567890abcdef",
            "ghr_1234567890abcdef",
            "github_pat_11ABCDEF",
            &"a".repeat(65),
            "bad id",
        ] {
            assert!(!is_oauth_client_id(bad), "{bad:?}");
        }
    }
}
