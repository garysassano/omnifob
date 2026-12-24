//! `fob login` and `fob logout`: signing in to an integration and out again.

use std::io::Read;

use anyhow::bail;
use dialoguer::console::Term;
use omnifob_core::config::CloudflareTokenType;
use omnifob_core::config::{GitHubSignIn, GitHubTokenKind};
use omnifob_core::history::{self, History};
use omnifob_core::providers::{self, aws, azure, cloudflare, gcp, github, token};
use omnifob_core::{Error, Integration};

use crate::login_ui::{
    self, InputOptions, OpenMode, Screen, ScreenHeader, SwitchTo, UrlPrompt, WaitOutcome,
};
use crate::picker::{Choice, Picker, Sort, Tint};
use crate::sync::{SignInState, sign_in_state};
use crate::{App, agent, clipboard, interactive, ui};

/// A hint, dim at a terminal.
fn hint(text: &str) -> dialoguer::console::StyledObject<&str> {
    dialoguer::console::style(text).dim()
}

/// Human-readable provider label shown in the sign-in header.
fn header(name: &str, provider: impl Into<String>, step: Option<&str>) -> ScreenHeader {
    ScreenHeader {
        integration: name.to_string(),
        provider: provider.into(),
        step: step.map(str::to_string),
    }
}

/// The provider of `integration` as the sign-in screens call it, with the
/// account where the config names one.
pub(crate) fn provider_name(integration: &Integration) -> String {
    match integration {
        Integration::AwsSso(_) => "AWS IAM Identity Center".to_string(),
        Integration::AwsLogin(_) => "AWS console sign-in".to_string(),
        Integration::AwsIam(_) => "AWS IAM user".to_string(),
        Integration::Gcp(_) => "Google Cloud".to_string(),
        Integration::Azure(_) => "Azure · Entra ID".to_string(),
        Integration::Cloudflare(_) => "Cloudflare".to_string(),
        Integration::GitHub(config) => format!("GitHub · {}", config.username),
        Integration::Token(config) => config
            .preset
            .as_deref()
            .and_then(|name| token::preset(name).ok())
            .map_or_else(
                || "Token".to_string(),
                |preset| format!("Token · {}", preset.title),
            ),
        Integration::Command(_) => "Command".to_string(),
    }
}

/// A colour per provider, so that types stand out in a list.
pub(crate) fn provider_tint(integration: &Integration) -> Option<Tint> {
    kind_tint(integration.kind())
}

/// The colour of an integration type name (`aws-sso`, `gcp`, `azure`, …).
pub(crate) fn kind_tint(kind: &str) -> Option<Tint> {
    match kind {
        "aws" | "aws-sso" | "aws-login" | "aws-iam" => Some((255, 178, 89)),
        "gcp" => Some((116, 170, 255)),
        "azure" => Some((86, 204, 242)),
        "cloudflare" => Some((255, 138, 101)),
        "github" => Some((188, 150, 255)),
        _ => None,
    }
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
        // (name, provider, sign-in state), the most recently used first.
        let rows: Vec<(&str, String, SignInState)> = names
            .iter()
            .map(|n| {
                (
                    *n,
                    provider_name(&self.config.integrations[*n]),
                    sign_in_state(&self.config, n),
                )
            })
            .collect();
        let choices: Vec<Choice> = rows
            .iter()
            .map(|(name, provider, state)| {
                Choice::new(*name)
                    .detail(provider)
                    .tint(provider_tint(&self.config.integrations[*name]))
                    .state(state.tone(), state.describe())
                    .state_compact(state.short_describe())
            })
            .collect();
        // What the command acts on comes first.
        let signing_in = command == "login";
        let sorts = vec![
            Sort::by_key("sign-in", &rows, |(_, _, state)| {
                let order = i16::from(state.order());
                if signing_in { -order } else { order }
            }),
            Sort::by_key("recent use", &rows, |_| ()),
            Sort::by_key("name", &rows, |(name, _, _)| name.to_lowercase()),
            Sort::by_key("type", &rows, |(name, provider, _)| {
                (provider.to_lowercase(), name.to_lowercase())
            }),
        ];
        let (title, prompt, enter, cancelled) = match command {
            "login" => (
                "Sign in",
                "Pick an integration.",
                "sign in",
                login_ui::SIGN_IN_CANCELLED,
            ),
            "remove" => (
                "Remove integration",
                "Pick an integration to remove.",
                "remove",
                "Removal cancelled.",
            ),
            _ => (
                "Sign out",
                "Pick an integration.",
                "sign out",
                "Sign-out cancelled.",
            ),
        };
        let picked = Picker {
            title,
            prompt,
            enter,
            search: true,
            start: None,
            sorts,
        }
        .pick(&choices)?
        .ok_or_else(|| ui::cancelled(cancelled))?;
        let name = rows[picked].0;
        Ok(name.to_string())
    }

    /// Asks for the address a browser on another device ended on, until it is
    /// this sign-in's answer or the time is up. Nothing pasted is shown.
    fn paste_redirect(
        &self,
        name: &str,
        attempt: &cloudflare::oauth::Attempt,
        mode: OpenMode,
        screen: &Screen,
        switch: Option<SwitchTo>,
    ) -> anyhow::Result<String> {
        let url = attempt.url();
        let prompt = cloudflare_consent_screen(name, &url, Some(switch), true);
        login_ui::show_paste_screen(&self.config, name, &prompt, mode, screen);
        let mut label = "Paste the whole address the browser ended on:".to_string();
        let mut first = true;
        loop {
            let typed = login_ui::prompt_input(
                &self.config,
                name,
                &InputOptions {
                    label: &label,
                    mask: true,
                    url: first.then_some(url.as_str()),
                    show_card: first,
                    open_mode: mode,
                    empty_reads_clipboard: false,
                    switch: switch.filter(|_| first).map(|to| (to, screen)),
                    deadline: Some(attempt.deadline),
                },
            )?;
            match attempt.pasted(&typed) {
                Ok(code) => return Ok(code),
                Err(omnifob_core::oauth::PasteError::Unusable(why)) => {
                    label = format!(
                        "{why} Paste the one starting with {}?",
                        cloudflare::oauth::REDIRECT_URI
                    );
                    first = false;
                }
                Err(refused) => return Err(refused.into()),
            }
        }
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
            && !matches!(integration, Integration::Cloudflare(c) if c.uses_oauth())
        {
            bail!(
                "--device-code only applies to AWS IAM Identity Center, AWS console sign-in, Google, Azure and Cloudflare browser sign-ins"
            );
        }
        let mode = OpenMode::resolve(no_browser);
        let screen = Screen::default();
        // Whether a browser on this machine can finish a sign-in here.
        let local_browser = !omnifob_core::oauth::browser_is_elsewhere();
        let this_machine = local_browser.then_some(SwitchTo::ThisMachine);
        let mut detail: Option<String> = None;
        let mut plain_detail: Option<String> = None;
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
                let mut flow = if device_code {
                    aws::sso::Flow::DeviceCode
                } else {
                    aws::sso::Flow::for_this_session()
                };
                loop {
                    let is_device = matches!(flow, aws::sso::Flow::DeviceCode);
                    let outcome = login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                        aws::sso::login(name, config, flow, move |prompt| {
                            let code_in_url = prompt
                                .user_code
                                .as_deref()
                                .is_some_and(|c| prompt.url.contains(c));
                            let (title, notes, plain_title, plain_notes) = if is_device {
                                (
                                    "Approve the sign-in on this PC or another device:".to_string(),
                                    Vec::new(),
                                    format!("fob: approve the sign-in for '{name}' on any device"),
                                    Vec::new(),
                                )
                            } else {
                                (
                                    "Approve the sign-in in your browser on this machine:"
                                        .to_string(),
                                    vec![
                                        "Signing in from another device? Press d to switch to cross-device sign-in.".to_string(),
                                    ],
                                    format!(
                                        "fob: approve the sign-in for '{name}' in your browser"
                                    ),
                                    vec![
                                        "The browser must run on this machine; elsewhere, use --device-code.".to_string(),
                                    ],
                                )
                            };
                            show(UrlPrompt {
                                header: header(
                                    name,
                                    if is_device {
                                        "AWS IAM Identity Center · cross-device"
                                    } else {
                                        "AWS IAM Identity Center"
                                    },
                                    None,
                                ),
                                title,
                                notes,
                                url: prompt.url.clone(),
                                code: prompt.user_code.clone(),
                                code_in_url,
                                switch: if is_device {
                                    this_machine
                                } else {
                                    Some(SwitchTo::OtherDevice)
                                },
                                plain_title,
                                plain_notes,
                            });
                        })
                    })
                    .await;
                    match outcome {
                        WaitOutcome::Completed(res) => {
                            res?;
                            break;
                        }
                        WaitOutcome::Switch => {
                            flow = if is_device {
                                aws::sso::Flow::Browser
                            } else {
                                aws::sso::Flow::DeviceCode
                            };
                        }
                        WaitOutcome::Cancelled => {
                            return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                        }
                    }
                }
            }
            Integration::AwsLogin(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through the AWS console; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mut browser_here = !device_code && local_browser;
                let identity = loop {
                    if !browser_here && !interactive() {
                        bail!(
                            "no terminal to paste the AWS code into; run `fob login {name}` in one"
                        );
                    }
                    if browser_here {
                        let outcome = login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                            aws::login::login(
                                name,
                                config,
                                true,
                                move |url| {
                                    show(UrlPrompt {
                                        header: header(name, "AWS console sign-in", None),
                                        title: "Pick the console session in your browser on this machine:".to_string(),
                                        notes: vec![
                                            "Signing in from another device? Press d to switch to cross-device sign-in.".to_string(),
                                        ],
                                        url: url.to_string(),
                                        code: None,
                                        code_in_url: false,
                                        switch: Some(SwitchTo::OtherDevice),
                                        plain_title: format!(
                                            "fob: pick the console session for '{name}' in your browser"
                                        ),
                                        plain_notes: vec![
                                            "The browser must run on this machine; elsewhere, use --device-code.".to_string(),
                                        ],
                                    });
                                },
                                || unreachable!("browser_here does not call paste"),
                            )
                        })
                        .await;
                        match outcome {
                            WaitOutcome::Completed(res) => break res?,
                            WaitOutcome::Switch => browser_here = !browser_here,
                            WaitOutcome::Cancelled => {
                                return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                            }
                        }
                    } else {
                        let paste_url = std::cell::RefCell::new(String::new());
                        let outcome = aws::login::login(
                            name,
                            config,
                            false,
                            |url| {
                                *paste_url.borrow_mut() = url.to_string();
                                let prompt = UrlPrompt {
                                    header: header(
                                        name,
                                        "AWS console sign-in · cross-device",
                                        None,
                                    ),
                                    title: "Open this link on any device, pick the console session, and copy the code AWS shows:".to_string(),
                                    notes: Vec::new(),
                                    url: url.to_string(),
                                    code: None,
                                    code_in_url: false,
                                    switch: this_machine,
                                    plain_title: format!(
                                        "fob: open this on any device, pick the console session for '{name}', and copy the code AWS shows"
                                    ),
                                    plain_notes: Vec::new(),
                                };
                                login_ui::show_paste_screen(&self.config, name, &prompt, mode, &screen);
                            },
                            || {
                                let url = paste_url.borrow();
                                login_ui::prompt_input(
                                    &self.config,
                                    name,
                                    &InputOptions {
                                        label: "Paste the authorization code from AWS below:",
                                        mask: true,
                                        url: Some(url.as_str()),
                                        show_card: true,
                                        open_mode: mode,
                                        empty_reads_clipboard: false,
                                        switch: this_machine.map(|to| (to, &screen)),
                                        deadline: None,
                                    },
                                )
                            },
                        )
                        .await;
                        match outcome {
                            Err(e) if e.is::<login_ui::Switched>() => browser_here = true,
                            res => break res?,
                        }
                    }
                };
                detail = Some(format!("{identity} (renews up to 12h)"));
                plain_detail = Some(format!(
                    "signed in to AWS as {identity}; credentials renew until the sign-in ends (12 hours by default)"
                ));
            }
            Integration::Gcp(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through Google; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mut browser_here = !device_code && local_browser;
                let can_cross_device = config.client_id.is_none();
                let email = loop {
                    if !browser_here && !interactive() {
                        bail!(
                            "no terminal to paste Google's code into; run `fob login {name}` in one"
                        );
                    }
                    if browser_here {
                        let outcome = login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                            gcp::login(
                                name,
                                config,
                                true,
                                move |url| {
                                    let notes = if can_cross_device {
                                        vec![
                                            "Signing in from another device? Press d to switch to cross-device sign-in.".to_string(),
                                        ]
                                    } else {
                                        vec![
                                            "The browser must run on this machine.".to_string(),
                                        ]
                                    };
                                    show(UrlPrompt {
                                        header: header(name, "Google Cloud", None),
                                        title: "Approve the sign-in in your browser on this machine:"
                                            .to_string(),
                                        notes,
                                        url: url.to_string(),
                                        code: None,
                                        code_in_url: false,
                                        switch: can_cross_device.then_some(SwitchTo::OtherDevice),
                                        plain_title: format!(
                                            "fob: approve the sign-in for '{name}' in your browser"
                                        ),
                                        plain_notes: vec![
                                            "The browser must run on this machine; elsewhere, use --device-code.".to_string(),
                                        ],
                                    });
                                },
                                || unreachable!("browser_here does not call paste"),
                            )
                        })
                        .await;
                        match outcome {
                            WaitOutcome::Completed(res) => break res?,
                            WaitOutcome::Switch => browser_here = !browser_here,
                            WaitOutcome::Cancelled => {
                                return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                            }
                        }
                    } else {
                        let paste_url = std::cell::RefCell::new(String::new());
                        let outcome = gcp::login(
                            name,
                            config,
                            false,
                            |url| {
                                *paste_url.borrow_mut() = url.to_string();
                                let prompt = UrlPrompt {
                                    header: header(name, "Google Cloud · cross-device", None),
                                    title: "Open this link on any device, approve the sign-in, and copy the code Google shows:".to_string(),
                                    notes: Vec::new(),
                                    url: url.to_string(),
                                    code: None,
                                    code_in_url: false,
                                    switch: this_machine,
                                    plain_title: format!(
                                        "fob: open this on any device, approve the sign-in for '{name}', and copy the code Google shows"
                                    ),
                                    plain_notes: Vec::new(),
                                };
                                login_ui::show_paste_screen(&self.config, name, &prompt, mode, &screen);
                            },
                            || {
                                let url = paste_url.borrow();
                                login_ui::prompt_input(
                                    &self.config,
                                    name,
                                    &InputOptions {
                                        label: "Paste the authorization code from Google below:",
                                        mask: true,
                                        url: Some(url.as_str()),
                                        show_card: true,
                                        open_mode: mode,
                                        empty_reads_clipboard: false,
                                        switch: this_machine.map(|to| (to, &screen)),
                                        deadline: None,
                                    },
                                )
                            },
                        )
                        .await;
                        match outcome {
                            Err(e) if e.is::<login_ui::Switched>() => browser_here = true,
                            res => break res?,
                        }
                    }
                };
                detail = Some(email.clone());
                plain_detail = Some(format!("signed in to Google as {email}"));
            }
            Integration::Azure(config) => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through Entra ID; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mut browser_here = !device_code && local_browser;
                let username = loop {
                    let is_device = !browser_here;
                    let outcome = login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                        azure::login(name, config, browser_here, move |prompt| {
                            let (title, notes, plain_title, plain_notes) = if is_device {
                                (
                                    "Approve the sign-in on this PC or another device:".to_string(),
                                    Vec::new(),
                                    format!("fob: approve the sign-in for '{name}' on any device"),
                                    Vec::new(),
                                )
                            } else {
                                (
                                    "Approve the sign-in in your browser on this machine:"
                                        .to_string(),
                                    vec![
                                        "Signing in from another device? Press d to switch to cross-device sign-in.".to_string(),
                                    ],
                                    format!(
                                        "fob: approve the sign-in for '{name}' in your browser"
                                    ),
                                    vec![
                                        "The browser must run on this machine; elsewhere, use --device-code.".to_string(),
                                    ],
                                )
                            };
                            show(UrlPrompt {
                                header: header(
                                    name,
                                    if is_device {
                                        "Azure · Entra ID · cross-device"
                                    } else {
                                        "Azure · Entra ID"
                                    },
                                    None,
                                ),
                                title,
                                notes,
                                url: prompt.url.to_string(),
                                code: prompt.user_code.map(str::to_string),
                                code_in_url: false,
                                switch: if is_device {
                                    this_machine
                                } else {
                                    Some(SwitchTo::OtherDevice)
                                },
                                plain_title,
                                plain_notes,
                            });
                        })
                    })
                    .await;
                    match outcome {
                        WaitOutcome::Completed(res) => break res?,
                        WaitOutcome::Switch => browser_here = !browser_here,
                        WaitOutcome::Cancelled => {
                            return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                        }
                    }
                };
                detail = Some(username.clone());
                plain_detail = Some(format!("signed in to Entra ID as {username}"));
            }
            Integration::Cloudflare(config) if config.uses_oauth() => {
                if token_stdin || from_clipboard {
                    bail!("'{name}' signs in through the browser; it takes no token");
                }
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                if device_code && !interactive() {
                    bail!(
                        "no terminal to paste the address into; run `fob login {name} --device-code` in one"
                    );
                }
                // Without a terminal nothing can be pasted, but a forwarded
                // port may still bring the browser's answer here.
                let mut browser_here = !device_code && (local_browser || !interactive());
                let attempt = cloudflare::oauth::Attempt::new(name, config)?;
                let code = loop {
                    if browser_here {
                        let outcome =
                            login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                                attempt.callback(move |url| {
                                    show(cloudflare_consent_screen(name, url, None, local_browser));
                                })
                            })
                            .await;
                        match outcome {
                            WaitOutcome::Completed(res) => break res?,
                            WaitOutcome::Switch => browser_here = false,
                            WaitOutcome::Cancelled => {
                                return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                            }
                        }
                    } else {
                        match self.paste_redirect(name, &attempt, mode, &screen, this_machine) {
                            Err(e) if e.is::<login_ui::Switched>() => browser_here = true,
                            code => break code?,
                        }
                    }
                };
                let session = attempt.finish(config, &code).await?;
                if let Some(ends) = session {
                    let until = ends.strftime("%Y-%m-%d %H:%M UTC");
                    detail = Some(format!("session lasts until {until}"));
                    plain_detail = Some(format!(
                        "Cloudflare session for '{name}' lasts until {until}"
                    ));
                }
            }
            Integration::Cloudflare(config) => {
                let token = if token_stdin {
                    read_stdin()?
                } else if from_clipboard {
                    clipboard::read_token()?
                } else {
                    if !interactive() {
                        bail!(
                            "no terminal to prompt for the token; copy it and use --from-clipboard, or pipe it to --token-stdin"
                        );
                    }
                    let url = cloudflare::bootstrap_url(config);
                    let (title, note) = cloudflare_bootstrap_notes(config.minting());
                    let prompt = UrlPrompt {
                        header: header(name, "Cloudflare · bootstrap token", None),
                        title: title.to_string(),
                        notes: vec![note.to_string()],
                        url: url.clone(),
                        code: None,
                        code_in_url: false,
                        switch: None,
                        plain_title: cloudflare_bootstrap_help(config.minting()).to_string(),
                        plain_notes: Vec::new(),
                    };
                    login_ui::show_paste_screen(&self.config, name, &prompt, mode, &screen);
                    let typed = login_ui::prompt_input(
                        &self.config,
                        name,
                        &InputOptions {
                            label: "Paste the token below:",
                            mask: true,
                            url: Some(&url),
                            show_card: true,
                            open_mode: mode,
                            empty_reads_clipboard: true,
                            switch: None,
                            deadline: None,
                        },
                    )?;
                    if typed.trim().is_empty() {
                        clipboard::read_token()?
                    } else {
                        typed
                    }
                };
                if let Some(expires_at) = cloudflare::login(name, config, &token).await? {
                    let until = expires_at.strftime("%Y-%m-%d %H:%M UTC");
                    detail = Some(format!("bootstrap token expires {until}"));
                    plain_detail = Some(format!(
                        "Cloudflare session for '{name}' lasts until {until} (the bootstrap token expires then)"
                    ));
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
                    let text = read_stdin()?;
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
                    eprint!(
                        "{}",
                        login_ui::render_header(&header(name, "AWS IAM user", None))
                    );
                    let id = login_ui::prompt_input(
                        &self.config,
                        name,
                        &InputOptions {
                            label: "Access key ID:",
                            mask: false,
                            url: None,
                            show_card: false,
                            open_mode: OpenMode::NoBrowser,
                            empty_reads_clipboard: false,
                            switch: None,
                            deadline: None,
                        },
                    )?;
                    let secret = login_ui::prompt_input(
                        &self.config,
                        name,
                        &InputOptions {
                            label: "Secret access key:",
                            mask: true,
                            url: None,
                            show_card: false,
                            open_mode: OpenMode::NoBrowser,
                            empty_reads_clipboard: false,
                            switch: None,
                            deadline: None,
                        },
                    )?;
                    (id, secret)
                };
                let arn = aws::iam::login(name, config, &key_id, &secret).await?;
                detail = Some(format!("{arn} (stored in keychain)"));
                plain_detail = Some(format!(
                    "the access key belongs to {arn}; it stays in the keychain"
                ));
            }
            Integration::GitHub(config)
                if !token_stdin && !from_clipboard && config.sign_in == GitHubSignIn::Oauth =>
            {
                if !force && self.keeps_sign_in(name, integration).await {
                    return Ok(());
                }
                let mut config = config.clone();
                let two_step_app =
                    github::client_id(&config).is_none() && interactive() && !agent::active();
                let new_client_id = if two_step_app {
                    let id = self.github_oauth_app(name, &config.username, mode)?;
                    config.client_id = Some(id.clone());
                    Some(id)
                } else {
                    None
                };
                let mut saved_client_id = new_client_id;
                let username = config.username.clone();
                let step = two_step_app.then_some("Step 2 of 2");
                let outcome = login_ui::run_waiting(&self.config, name, mode, &screen, |show| {
                    github::device_login(name, &config, move |start| {
                        // Persist the newly entered client_id only once GitHub
                        // accepted it for the device flow.
                        if let Some(client_id) = saved_client_id.take()
                            && let Err(e) = save_github_client_id(name, &client_id)
                        {
                            tracing::warn!("could not save client_id to config: {e:#}");
                        }
                        show(UrlPrompt {
                            header: header(name, format!("GitHub · {username}"), step),
                            title: format!(
                                "Approve the sign-in on GitHub as {username} (on this PC or another device):"
                            ),
                            notes: Vec::new(),
                            url: start.url.clone(),
                            code: Some(start.user_code.clone()),
                            code_in_url: false,
                            switch: None,
                            plain_title: format!(
                                "fob: approve the sign-in to '{name}' on GitHub, as {username}"
                            ),
                            plain_notes: Vec::new(),
                        });
                    })
                })
                .await;
                let account = match outcome {
                    WaitOutcome::Completed(res) => res?,
                    WaitOutcome::Switch => unreachable!("GitHub only has the device flow"),
                    WaitOutcome::Cancelled => {
                        return Err(ui::cancelled(login_ui::SIGN_IN_CANCELLED));
                    }
                };
                let desc = account.describe();
                detail = Some(desc.clone());
                plain_detail = Some(format!("the token acts as {desc}"));
            }
            Integration::GitHub(config) => {
                let token = if token_stdin {
                    read_stdin()?
                } else if from_clipboard {
                    clipboard::read_token()?
                } else {
                    if !interactive() {
                        bail!(
                            "no terminal to prompt for the token; copy it and use --from-clipboard, or pipe it to --token-stdin"
                        );
                    }
                    let url = github::new_token_url(name, config);
                    let account = format!(" as {}", config.username);
                    let (title, note, plain) = if config.token_kind() == GitHubTokenKind::Classic {
                        (
                            format!("Create a classic personal access token{account} on GitHub:"),
                            "Scopes for gh and git are pre-ticked. Pick Expiration there; for SAML SSO orgs, click Configure SSO afterwards.".to_string(),
                            format!(
                                "fob: create a classic personal access token{account} on GitHub; the page opens with the scopes gh and git need ticked. Pick its Expiration there, since the classic page takes no preset. For an organisation with SAML single sign-on, click Configure SSO next to the new token and authorize it there:"
                            ),
                        )
                    } else {
                        (
                            format!(
                                "Create a fine-grained personal access token{account} on GitHub:"
                            ),
                            "Owner, 30-day expiry, and permissions for gh and git are pre-filled. Choose repositories, then click Generate.".to_string(),
                            format!(
                                "fob: create a fine-grained personal access token{account} on GitHub; the page opens with its owner, a 30-day expiry and the permissions gh and git need filled in. Choose its repositories there, then Generate:"
                            ),
                        )
                    };
                    let prompt = UrlPrompt {
                        header: header(name, format!("GitHub · {}", config.username), None),
                        title,
                        notes: vec![note],
                        url: url.clone(),
                        code: None,
                        code_in_url: false,
                        switch: None,
                        plain_title: plain,
                        plain_notes: Vec::new(),
                    };
                    login_ui::show_paste_screen(&self.config, name, &prompt, mode, &screen);
                    let typed = login_ui::prompt_input(
                        &self.config,
                        name,
                        &InputOptions {
                            label: "Paste the token below:",
                            mask: true,
                            url: Some(&url),
                            show_card: true,
                            open_mode: mode,
                            empty_reads_clipboard: true,
                            switch: None,
                            deadline: None,
                        },
                    )?;
                    if typed.trim().is_empty() {
                        clipboard::read_token()?
                    } else {
                        typed
                    }
                };
                let account = github::login(name, config, &token).await?;
                let desc = account.describe();
                detail = Some(desc.clone());
                plain_detail = Some(format!("the token acts as {desc}"));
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
                        read_stdin()?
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
                    eprint!("{}", login_ui::render_header(&header(name, "token", None)));
                    for secret in &names {
                        let label = format!("{secret}:");
                        let value = login_ui::prompt_input(
                            &self.config,
                            name,
                            &InputOptions {
                                label: &label,
                                mask: true,
                                url: None,
                                show_card: false,
                                open_mode: OpenMode::NoBrowser,
                                empty_reads_clipboard: false,
                                switch: None,
                                deadline: None,
                            },
                        )?;
                        values.insert(secret.clone(), value);
                    }
                }
                token::login(name, config, values).await?;
            }
        }
        login_ui::print_signed_in(name, detail.as_deref(), plain_detail.as_deref());
        Ok(())
    }

    /// Registers the OAuth app that `name`, an `oauth_app = "own"` integration
    /// without `client_id`, signs in through: one of its own, on account
    /// `username`. GitHub shows an app's owner when someone approves it, so an
    /// app shared with another integration ties the two accounts together; one
    /// is used only when the person confirms. Saves the client ID in the
    /// integration's table of the config.
    fn github_oauth_app(
        &self,
        name: &str,
        username: &str,
        mode: OpenMode,
    ) -> anyhow::Result<String> {
        let term = Term::stderr();
        let url = github::new_oauth_app_url(username);
        let prompt = UrlPrompt {
            header: header(name, format!("GitHub · {username}"), Some("Step 1 of 2")),
            title: format!("Register an OAuth app once for {username}. The form opens pre-filled:"),
            notes: vec![
                "• Untick Allow wildcard matching".to_string(),
                "• Untick Expire user access tokens".to_string(),
                "• Click Register application, then copy the Client ID".to_string(),
            ],
            url: url.clone(),
            code: None,
            code_in_url: false,
            switch: None,
            plain_title: format!(
                "fob: register an OAuth app for '{name}' on GitHub, as {username} (once per account)"
            ),
            plain_notes: vec![
                "• untick Allow wildcard matching".to_string(),
                "• untick Expire user access tokens".to_string(),
                "• click Register application, then copy the Client ID".to_string(),
            ],
        };
        login_ui::show_paste_screen(&self.config, name, &prompt, mode, &Screen::default());

        // Over SSH the clipboard fob reads is the remote machine's, not the
        // one the Client ID was copied on; it is pasted into the prompt.
        let clipboard_here = !clipboard::over_ssh();
        let mut first = true;
        let client_id = loop {
            let show_card = std::mem::replace(&mut first, false);
            let typed = login_ui::prompt_input(
                &self.config,
                name,
                &InputOptions {
                    label: "Paste the Client ID below:",
                    mask: false,
                    url: Some(&url),
                    show_card,
                    open_mode: mode,
                    empty_reads_clipboard: clipboard_here,
                    switch: None,
                    deadline: None,
                },
            )?;
            let id = if clipboard_here && typed.is_empty() {
                match clipboard::read() {
                    Ok(id) if is_oauth_client_id(&id) => {
                        eprintln!("  {}", hint(&format!("took {id} from the clipboard")));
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
            } else if is_oauth_client_id(&typed) {
                typed
            } else {
                eprintln!(
                    "fob: enter an OAuth app's client ID, such as Ov23li... (not a personal access token)"
                );
                continue;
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
        if !force && self.keeps_sign_in_with(name, integration, !json).await {
            providers::forget_started_sign_in(name, integration).await?;
            if json {
                let kept = serde_json::json!({ "integration": name, "status": "kept" });
                println!("{}", serde_json::to_string_pretty(&kept)?);
            }
            return Ok(());
        }
        let (provider, url, code, expires_at) = match integration {
            Integration::AwsSso(config) => {
                let started = aws::sso::start_device_login(name, config).await?;
                (
                    "AWS IAM Identity Center · two-step",
                    started.prompt.url,
                    started.prompt.user_code.unwrap_or_default(),
                    started.expires_at,
                )
            }
            Integration::Azure(config) => {
                let started = azure::start_device_login(name, config).await?;
                (
                    "Azure · Entra ID · two-step",
                    started.url,
                    started.user_code,
                    started.expires_at,
                )
            }
            Integration::GitHub(config) => {
                let started = github::start_device_login(name, config).await?;
                (
                    "GitHub · two-step",
                    started.url,
                    started.user_code,
                    started.expires_at,
                )
            }
            _ => unreachable!("checked above"),
        };
        let mode = OpenMode::resolve(no_browser);
        let code_in_url = !code.is_empty() && url.contains(&code);
        let prompt = UrlPrompt {
            header: header(name, provider, None),
            title: "Approve the sign-in on any device:".to_string(),
            notes: Vec::new(),
            url: url.clone(),
            code: Some(code.clone()),
            code_in_url,
            switch: None,
            plain_title: format!("fob: approve the sign-in for '{name}' on any device"),
            plain_notes: Vec::new(),
        };
        let expires_hm = expires_at.strftime("%H:%M UTC").to_string();
        login_ui::print_start_screen(&self.config, name, &prompt, mode, &expires_hm);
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
        let pending = providers::has_started_sign_in(name, integration)?;
        // `--start` kept a sign-in that works, or another `--wait` finished
        // it, so there is nothing to wait for; a sign-in started before it,
        // its code expired, goes too.
        if !pending && self.keeps_sign_in(name, integration).await {
            providers::tidy_started_sign_in(name, integration).await?;
            return Ok(());
        }
        let mut detail: Option<String> = None;
        let mut plain_detail: Option<String> = None;
        match integration {
            Integration::AwsSso(config) => aws::sso::finish_device_login(name, config).await?,
            Integration::Azure(config) => {
                let username = azure::finish_device_login(name, config).await?;
                detail = Some(username.clone());
                plain_detail = Some(format!("signed in to Entra ID as {username}"));
            }
            Integration::GitHub(config) => {
                let account = github::finish_device_login(name, config).await?;
                let desc = account.describe();
                detail = Some(desc.clone());
                plain_detail = Some(format!("the token acts as {desc}"));
            }
            _ => unreachable!("checked above"),
        }
        login_ui::print_signed_in(name, detail.as_deref(), plain_detail.as_deref());
        Ok(())
    }

    /// Keeps a browser sign-in that still works instead of opening the
    /// browser again; returns whether it did.
    async fn keeps_sign_in(&self, name: &str, integration: &Integration) -> bool {
        self.keeps_sign_in_with(name, integration, true).await
    }

    async fn keeps_sign_in_with(
        &self,
        name: &str,
        integration: &Integration,
        spinner: bool,
    ) -> bool {
        let check = providers::keepable_sign_in(name, integration);
        let detail = if spinner {
            login_ui::with_spinner(&format!("Checking sign-in for '{name}'..."), check).await
        } else {
            check.await
        };
        match detail {
            Some(detail) => {
                login_ui::print_kept_sign_in(name, &detail);
                true
            }
            None => false,
        }
    }

    /// The Cloudflare accounts integration `name`'s profiles are in.
    pub(crate) fn cloudflare_accounts(&self, name: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .stored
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
                login_ui::print_sign_out_failed(name, &e);
                failed.push(name.as_str());
            }
        }
        if !failed.is_empty() {
            bail!("could not sign out of {}", failed.join(", "));
        }
        Ok(())
    }

    /// Signs out of `name` and prints the result.
    pub(crate) async fn logout(&mut self, name: &str) -> anyhow::Result<()> {
        let outcome = self.sign_out(name).await?;
        outcome.print(name);
        Ok(())
    }

    /// Revokes remote sessions/tokens where supported, deletes stored sign-in
    /// state and cached profile credentials, emits any warnings, and returns
    /// the structured outcome.
    pub(crate) async fn sign_out(&mut self, name: &str) -> anyhow::Result<LogoutOutcome> {
        self.sign_out_with(name, false).await
    }

    /// Like [`Self::sign_out`], but stops before deleting local sign-in state
    /// if any remote revocation fails so the caller can preserve the config
    /// and let the user retry. The session outlives tokens it could not
    /// delete, as only it can delete them on the next try.
    pub(crate) async fn sign_out_strict(&mut self, name: &str) -> anyhow::Result<LogoutOutcome> {
        self.sign_out_with(name, true).await
    }

    async fn sign_out_with(
        &mut self,
        name: &str,
        keep_on_remote_failure: bool,
    ) -> anyhow::Result<LogoutOutcome> {
        let integration = self.config.integration(name)?.clone();
        let accounts = self.cloudflare_accounts(name);
        let mut outcome = login_ui::with_spinner(&format!("Signing out of '{name}'..."), async {
            let mut outcome = LogoutOutcome::default();
            // Signing out also ends the access omnifob handed out.
            match providers::revoke_all(name, &integration, &accounts).await {
                Ok(n) => outcome.deleted_tokens = n,
                Err(Error::NeedsLogin { .. }) => outcome.remote_failures.push(RemoteFailure {
                    run: Some(format!("fob login {name}")),
                    message: format!(
                        "the sign-in of '{name}' has ended, so tokens it minted were not deleted; \
                         they stay valid until they expire, or until `fob login {name}` and \
                         `fob revoke --all`"
                    ),
                }),
                Err(e) => outcome.remote_failures.push(RemoteFailure {
                    run: None,
                    message: format!("could not delete minted tokens: {e:#}"),
                }),
            }
            if keep_on_remote_failure && !outcome.remote_failures.is_empty() {
                return outcome;
            }
            if let Integration::AwsSso(config) = &integration {
                match aws::sso::end_session(name, config).await {
                    Ok(true) => outcome.remote_revoked = Some(RemoteRevoked::AwsSso),
                    Ok(false) => {}
                    Err(e) => outcome.remote_failures.push(RemoteFailure {
                        run: None,
                        message: format!("could not end the IAM Identity Center session: {e:#}"),
                    }),
                }
            }
            if let Integration::Gcp(_) = &integration {
                match gcp::end_session(name).await {
                    Ok(true) => outcome.remote_revoked = Some(RemoteRevoked::Gcp),
                    Ok(false) => {}
                    Err(e) => outcome.remote_failures.push(RemoteFailure {
                        run: None,
                        message: format!("could not revoke the Google sign-in: {e:#}"),
                    }),
                }
            }
            if let Integration::Cloudflare(config) = &integration {
                match cloudflare::end_session(name, config).await {
                    Ok(true) if config.uses_oauth() => {
                        outcome.remote_revoked = Some(RemoteRevoked::CloudflareOauth);
                    }
                    Ok(true) => outcome.remote_revoked = Some(RemoteRevoked::CloudflareBootstrap),
                    Ok(false) | Err(Error::NeedsLogin { .. }) => {}
                    Err(e) if config.uses_oauth() => {
                        outcome.remote_failures.push(RemoteFailure {
                            run: None,
                            message: format!("could not revoke the browser sign-in: {e:#}"),
                        });
                    }
                    Err(e) => outcome.remote_failures.push(RemoteFailure {
                        run: None,
                        message: format!("could not delete the session's bootstrap token: {e:#}"),
                    }),
                }
            }
            outcome
        })
        .await;

        if keep_on_remote_failure && !outcome.remote_failures.is_empty() {
            outcome.emit_warnings(name);
            return Ok(outcome);
        }

        outcome.cleared_ended_note = providers::ended::get(name).is_some();
        outcome.had_sign_in = providers::logout(name, &integration).await?;
        if let Some(synced) = self.stored.integrations.get(name) {
            outcome.forgotten = providers::forget_credentials(&synced.profiles);
        }
        outcome.emit_warnings(name);
        Ok(outcome)
    }
}

/// A provider-side session or token revocation performed during sign-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteRevoked {
    AwsSso,
    Gcp,
    CloudflareOauth,
    CloudflareBootstrap,
}

impl RemoteRevoked {
    fn summary(self) -> &'static str {
        match self {
            Self::AwsSso => "ended IAM Identity Center session",
            Self::Gcp => "revoked Google sign-in",
            Self::CloudflareOauth => "revoked browser sign-in",
            Self::CloudflareBootstrap => "deleted session bootstrap token",
        }
    }

    fn plain_line(self) -> &'static str {
        match self {
            Self::AwsSso => "ended the IAM Identity Center session",
            Self::Gcp => "revoked the Google sign-in",
            Self::CloudflareOauth => "revoked the browser sign-in",
            Self::CloudflareBootstrap => "deleted the session's bootstrap token",
        }
    }
}

/// A remote revocation or token-deletion warning collected during sign-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteFailure {
    pub(crate) message: String,
    pub(crate) run: Option<String>,
}

/// Structured outcome of signing out of one integration.
#[derive(Debug, Default)]
pub(crate) struct LogoutOutcome {
    pub(crate) had_sign_in: bool,
    pub(crate) cleared_ended_note: bool,
    pub(crate) forgotten: providers::Forgotten,
    pub(crate) deleted_tokens: usize,
    pub(crate) remote_revoked: Option<RemoteRevoked>,
    pub(crate) remote_failures: Vec<RemoteFailure>,
}

impl LogoutOutcome {
    /// Whether sign-out removed any local or remote state.
    pub(crate) fn acted(&self) -> bool {
        self.had_sign_in
            || self.cleared_ended_note
            || self.forgotten.deleted > 0
            || self.deleted_tokens > 0
            || self.remote_revoked.is_some()
    }

    /// Concise detail for the interactive `— …` suffix.
    fn detail(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(revoked) = self.remote_revoked {
            parts.push(revoked.summary().to_string());
        }
        if self.deleted_tokens > 0 {
            let noun = if self.deleted_tokens == 1 {
                "token"
            } else {
                "tokens"
            };
            parts.push(format!("deleted {} minted {noun}", self.deleted_tokens));
        }
        if !self.had_sign_in && self.forgotten.deleted > 0 {
            parts.push("cleared cached credentials".to_string());
        } else if !self.had_sign_in && self.cleared_ended_note && parts.is_empty() {
            parts.push("cleared expired session state".to_string());
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// Extra `fob:` lines emitted in plain (non-interactive) mode.
    fn plain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.deleted_tokens > 0 {
            lines.push(format!(
                "deleted {} token(s) omnifob had minted",
                self.deleted_tokens
            ));
        }
        if let Some(revoked) = self.remote_revoked {
            lines.push(revoked.plain_line().to_string());
        }
        lines
    }

    /// Extra parenthetical detail in plain mode when no sign-in existed but
    /// local cached credentials or ended-session state were cleared.
    fn plain_detail(&self) -> Option<&'static str> {
        if !self.had_sign_in && self.forgotten.deleted > 0 {
            Some("cleared cached credentials")
        } else if !self.had_sign_in && self.cleared_ended_note {
            Some("cleared expired session state")
        } else {
            None
        }
    }

    fn emit_warnings(&self, name: &str) {
        for failure in &self.remote_failures {
            match &failure.run {
                Some(run) => tracing::warn!(run = run.as_str(), "{}", failure.message),
                None => tracing::warn!("{}", failure.message),
            }
        }
        if self.forgotten.failed > 0 {
            tracing::warn!(
                "could not delete {} cached credential entry(s) for '{name}'",
                self.forgotten.failed
            );
        }
    }

    pub(crate) fn print(&self, name: &str) {
        let detail = self.detail();
        let plain_lines = self.plain_lines();
        login_ui::print_signed_out(
            name,
            self.acted(),
            detail.as_deref(),
            &plain_lines,
            self.plain_detail(),
        );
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

/// The screen of a Cloudflare sign-in, with what to do on the consent pages
/// one step per line. With `paste`, it is answered on another device, and
/// that is the way to switch back to this one.
fn cloudflare_consent_screen(
    name: &str,
    url: &str,
    paste: Option<Option<SwitchTo>>,
    local_browser: bool,
) -> UrlPrompt {
    let mut steps = vec![
        "1. Select every account fob should reach, then Review permissions.".to_string(),
        "2. Under Additional access > Sensitive scopes, turn on Account API Tokens Write."
            .to_string(),
        "3. Check the accounts (Edit changes them), then Authorize.".to_string(),
    ];
    let mut plain_notes = steps.clone();
    let (title, switch) = match paste {
        Some(switch) => {
            steps.push("4. The browser may then say it cannot reach localhost. Copy the whole address from its address bar and paste it here, and nowhere else: it completes this sign-in.".to_string());
            (
                "Open this link on any device and approve the sign-in:",
                switch,
            )
        }
        None => {
            steps.push(
                "Signing in from another device? Press d, also after approving there.".to_string(),
            );
            (
                "Approve the sign-in in your browser on this machine:",
                Some(SwitchTo::OtherDevice),
            )
        }
    };
    if !local_browser {
        plain_notes.push(format!(
            "The browser must reach port 8977 of this machine as its own localhost; without that, run `fob login {name}` in a terminal here and paste the address it ends on."
        ));
    }
    UrlPrompt {
        header: header(
            name,
            match paste {
                Some(_) => "Cloudflare · OAuth · cross-device",
                None => "Cloudflare · OAuth",
            },
            None,
        ),
        title: title.to_string(),
        notes: steps,
        url: url.to_string(),
        code: None,
        code_in_url: false,
        switch,
        plain_title: format!("fob: approve the sign-in for '{name}' in your browser"),
        plain_notes,
    }
}

/// Why `--start` and `--wait` do not apply to integration `name`, and how
/// it signs in instead.
/// The most `--token-stdin` reads: far more than any token, key or secret.
const MAX_STDIN: usize = 1 << 20;

/// What `--token-stdin` got, up to [`MAX_STDIN`]; never quoted in an error.
fn read_stdin() -> anyhow::Result<String> {
    read_secret_input(std::io::stdin().lock())
}

fn read_secret_input(input: impl Read) -> anyhow::Result<String> {
    let mut bytes = Vec::new();
    input.take(MAX_STDIN as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STDIN {
        bail!("--token-stdin reads at most {} MiB", MAX_STDIN >> 20);
    }
    String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("--token-stdin got bytes that are not UTF-8 text"))
}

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
        Integration::AwsLogin(_) | Integration::Gcp(_) | Integration::Cloudflare(_) => format!(
            "`fob login {name}` signs in to '{name}' through a browser on this machine, or with --device-code through what the browser shows there, pasted back here"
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
    let edit = crate::files::FileEdit::config()?;
    let path = edit.path().to_path_buf();
    let text =
        omnifob_core::config::set_integration_key(edit.text(), name, "client_id", client_id)?;
    edit.save_config(&text)?;
    eprintln!(
        "  {}",
        hint(&format!("saved as client_id in {}", path.display()))
    );
    eprintln!();
    Ok(())
}

fn cloudflare_bootstrap_notes(token_type: CloudflareTokenType) -> (&'static str, &'static str) {
    match token_type {
        CloudflareTokenType::User => (
            "Create a bootstrap token on Cloudflare that can create other tokens:",
            "Create Token → \"Create Additional Tokens\" → Use template, name it \"omnifob bootstrap\", then create and copy it.",
        ),
        CloudflareTokenType::Account => (
            "Create a pre-filled bootstrap token on Cloudflare:",
            "Review token → Create token → copy the token with the copy icon.",
        ),
    }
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
    fn token_stdin_is_bounded_and_never_quoted() {
        for len in [0, MAX_STDIN - 1, MAX_STDIN] {
            let text = "t".repeat(len);
            assert_eq!(read_secret_input(text.as_bytes()).unwrap().len(), len);
        }
        let e = read_secret_input("t".repeat(MAX_STDIN + 1).as_bytes()).unwrap_err();
        assert!(
            e.to_string().contains("1 MiB") && !e.to_string().contains("tt"),
            "{e}"
        );
        let e = read_secret_input(&b"secret\xff\xfe"[..])
            .unwrap_err()
            .to_string();
        assert!(e.contains("not UTF-8") && !e.contains("secret"), "{e}");
    }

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

    #[test]
    fn logout_outcome_reports_acted_and_details_accurately() {
        let idle = LogoutOutcome::default();
        assert!(!idle.acted());
        assert_eq!(idle.detail(), None);
        assert_eq!(idle.plain_detail(), None);
        assert!(idle.plain_lines().is_empty());

        let sso = LogoutOutcome {
            had_sign_in: true,
            remote_revoked: Some(RemoteRevoked::AwsSso),
            ..Default::default()
        };
        assert!(sso.acted());
        assert_eq!(
            sso.detail().as_deref(),
            Some("ended IAM Identity Center session")
        );
        assert_eq!(sso.plain_lines(), ["ended the IAM Identity Center session"]);
        assert_eq!(sso.plain_detail(), None);

        let cf = LogoutOutcome {
            had_sign_in: true,
            remote_revoked: Some(RemoteRevoked::CloudflareOauth),
            deleted_tokens: 2,
            ..Default::default()
        };
        assert_eq!(
            cf.detail().as_deref(),
            Some("revoked browser sign-in, deleted 2 minted tokens")
        );

        let cached_only = LogoutOutcome {
            forgotten: providers::Forgotten {
                deleted: 1,
                absent: 0,
                failed: 0,
            },
            ..Default::default()
        };
        assert!(cached_only.acted());
        assert_eq!(
            cached_only.detail().as_deref(),
            Some("cleared cached credentials")
        );
        assert_eq!(
            cached_only.plain_detail(),
            Some("cleared cached credentials")
        );

        let ended_only = LogoutOutcome {
            cleared_ended_note: true,
            ..Default::default()
        };
        assert!(ended_only.acted());
        assert_eq!(
            ended_only.detail().as_deref(),
            Some("cleared expired session state")
        );
        assert_eq!(
            ended_only.plain_detail(),
            Some("cleared expired session state")
        );
    }
}
