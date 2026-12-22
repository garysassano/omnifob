//! `fob add`: writes a new integration to the config, from options or from
//! a few questions, so a first setup needs no hand-written TOML.

use anyhow::{Context, bail};
use dialoguer::console::Term;
use omnifob_core::Config;
use omnifob_core::config::{NewValue, add_integration, check_integration_name, integration_toml};
use omnifob_core::process;
use omnifob_core::providers::aws::partition::check_region_name;
use omnifob_core::providers::token::{self, AuthScheme, Preset};

use crate::cli::{AddOauthApp, AddSignIn};
use crate::files::FileEdit;
use crate::login::{kind_tint, provider_name};
use crate::picker::{Choice, Picker, Sort, Tint};
use crate::{App, interactive, login_ui, ui};

/// One AWS sign-in method offered by `fob add` and `fob add aws`.
struct AwsMethod {
    kind: &'static str,
    name: &'static str,
    help: &'static str,
}

/// The AWS sign-in methods `fob add` writes, in the order the AWS picker offers them.
const AWS_METHODS: &[AwsMethod] = &[
    AwsMethod {
        kind: "aws-sso",
        name: "IAM Identity Center",
        help: "Sign in through your organisation's access portal (type aws-sso).",
    },
    AwsMethod {
        kind: "aws-login",
        name: "AWS console sign-in",
        help: "Pick a console session in the browser, as aws login does (type aws-login).",
    },
    AwsMethod {
        kind: "aws-iam",
        name: "IAM user",
        help: "Enter the user's access key; fob hands out only sessions (type aws-iam).",
    },
];

/// How a GitHub account signs in, by the kind of credential and then which one.
const GITHUB_SIGN_INS: &[(&str, &str)] = &[
    (
        "OAuth · GitHub CLI",
        "Approve in the browser, as gh does. Nothing to register.",
    ),
    (
        "OAuth · Git Credential Manager",
        "Approve in the browser. For organisations that allow it but not GitHub CLI.",
    ),
    (
        "OAuth · Your own app",
        "Approve in the browser. You register the app on this account first.",
    ),
    (
        "Token · Classic",
        "Create a personal access token on GitHub and paste it.",
    ),
];

const CLOUDFLARE_SIGN_INS: &[(&str, &str)] = &[
    (
        "OAuth · Your own client",
        "Approve in the browser; it renews itself. You register the client once.",
    ),
    (
        "Token · Bootstrap",
        "Create an API token in the Cloudflare dashboard and paste it.",
    ),
];

const BOOTSTRAP_OWNERS: &[(&str, &str)] = &[
    ("You", "The token reaches every account you belong to."),
    (
        "One account",
        "The token belongs to that account alone. You enter its ID next.",
    ),
];

struct OtherKind {
    kind: &'static str,
    label: &'static str,
    detail: &'static str,
    keywords: &'static str,
}

/// Non-AWS integration types `fob add` writes, with clean picker copy and
/// hidden search keywords.
const OTHER_KINDS: &[OtherKind] = &[
    OtherKind {
        kind: "gcp",
        label: "Google Cloud",
        detail: "OAuth",
        keywords: "gcp",
    },
    OtherKind {
        kind: "azure",
        label: "Azure",
        detail: "Entra ID",
        keywords: "azure",
    },
    OtherKind {
        kind: "cloudflare",
        label: "Cloudflare",
        detail: "OAuth · bootstrap token",
        keywords: "cloudflare",
    },
    OtherKind {
        kind: "github",
        label: "GitHub",
        detail: "OAuth · personal token",
        keywords: "github gh git",
    },
];

/// The kind names and descriptions for shell completion of `fob add`.
pub(crate) fn completion_kinds() -> Vec<(&'static str, &'static str)> {
    let mut kinds = Vec::with_capacity(1 + AWS_METHODS.len() + OTHER_KINDS.len());
    kinds.push(("aws", "AWS (pick a sign-in method)"));
    kinds.extend(AWS_METHODS.iter().map(|m| (m.kind, m.name)));
    kinds.extend(OTHER_KINDS.iter().map(|k| (k.kind, k.label)));
    kinds
}

fn concrete_kind_names() -> String {
    AWS_METHODS
        .iter()
        .map(|m| m.kind)
        .chain(OTHER_KINDS.iter().map(|k| k.kind))
        .collect::<Vec<_>>()
        .join(", ")
}

fn aws_commands_list() -> String {
    let commands: Vec<String> = AWS_METHODS
        .iter()
        .map(|m| format!("`fob add {}`", m.kind))
        .collect();
    match commands.as_slice() {
        [] => String::new(),
        [only] => only.clone(),
        [head @ .., last] => format!("{} or {last}", head.join(", ")),
    }
}

/// The options of `fob add`, as the command line gave them.
#[derive(Default)]
pub(crate) struct AddArgs {
    pub(crate) kind: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) start_url: Option<String>,
    pub(crate) sso_region: Option<String>,
    pub(crate) login_region: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) mfa_serial: Option<String>,
    pub(crate) tenant: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) projects: Vec<String>,
    pub(crate) sign_in: Option<AddSignIn>,
    pub(crate) oauth_app: Option<AddOauthApp>,
    pub(crate) client_id: Option<String>,
    pub(crate) account_id: Option<String>,
    pub(crate) vars: Vec<String>,
    pub(crate) login: bool,
    pub(crate) print: bool,
}

/// What `fob add <kind>` named before any interactive picker runs.
#[derive(Clone, Copy)]
enum RequestedKind {
    Aws,
    Kind(Kind),
}

impl RequestedKind {
    fn parse(kind: &str) -> anyhow::Result<Self> {
        if kind == "aws" {
            return Ok(Self::Aws);
        }
        Kind::parse(kind).map(Self::Kind)
    }
}

/// What is being added: an integration type, or `token` with a preset.
#[derive(Clone, Copy)]
enum Kind {
    Type(&'static str),
    Token(&'static Preset),
}

impl Kind {
    fn parse(kind: &str) -> anyhow::Result<Self> {
        if let Some(method) = AWS_METHODS.iter().find(|m| m.kind == kind) {
            return Ok(Kind::Type(method.kind));
        }
        if let Some(other) = OTHER_KINDS.iter().find(|k| k.kind == kind) {
            return Ok(Kind::Type(other.kind));
        }
        if let Some(preset) = token::PRESETS.iter().find(|p| p.name == kind) {
            return Ok(Kind::Token(preset));
        }
        match kind {
            "token" => bail!(
                "name the provider's preset instead of `token`, e.g. `fob add hetzner`; presets: {}. \
                 A provider without one goes in the config by hand (docs/guides/configuration.md#token-only-providers-token)",
                preset_names()
            ),
            "command" => bail!(
                "a command integration runs a program you name, so it goes in the config by hand \
                 (docs/guides/configuration.md#any-program-command)"
            ),
            other => bail!(
                "unknown type '{other}'; types: {}; token presets: {}",
                concrete_kind_names(),
                preset_names()
            ),
        }
    }

    /// The `type` written to the config.
    fn type_name(self) -> &'static str {
        match self {
            Kind::Type(name) => name,
            Kind::Token(_) => "token",
        }
    }

    /// The name suggested for a new integration of this kind.
    fn suggested_name(self, start_url: Option<&str>) -> String {
        match self {
            Kind::Type("aws-sso") => start_url
                .map(omnifob_core::import::portal_name)
                .unwrap_or_else(|| "aws".into()),
            Kind::Type("aws-login") => "console".into(),
            Kind::Type("aws-iam") => "iam".into(),
            Kind::Type("gcp") => "google".into(),
            Kind::Type("azure") => "azure".into(),
            Kind::Type("github") => "github".into(),
            Kind::Type(_) => "cloudflare".into(),
            Kind::Token(preset) => preset.name.into(),
        }
    }
}

fn preset_names() -> String {
    token::PRESETS
        .iter()
        .map(|p| p.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Which options apply to which types, so one given to another type is
/// refused rather than dropped.
fn check_options(kind: Kind, args: &AddArgs) -> anyhow::Result<()> {
    let ty = kind.type_name();
    let given = [
        ("--start-url", args.start_url.is_some(), &["aws-sso"][..]),
        ("--sso-region", args.sso_region.is_some(), &["aws-sso"]),
        (
            "--login-region",
            args.login_region.is_some(),
            &["aws-login"],
        ),
        (
            "--region",
            args.region.is_some(),
            &["aws-sso", "aws-login", "aws-iam"],
        ),
        ("--mfa-serial", args.mfa_serial.is_some(), &["aws-iam"]),
        ("--tenant", args.tenant.is_some(), &["azure"]),
        ("--username", args.username.is_some(), &["github"]),
        ("--project", !args.projects.is_empty(), &["gcp"]),
        (
            "--sign-in",
            args.sign_in.is_some(),
            &["github", "cloudflare"],
        ),
        ("--oauth-app", args.oauth_app.is_some(), &["github"]),
        (
            "--client-id",
            args.client_id.is_some(),
            &["cloudflare", "github"],
        ),
        ("--account-id", args.account_id.is_some(), &["cloudflare"]),
        ("--var", !args.vars.is_empty(), &["token"]),
    ];
    for (option, set, types) in given {
        if set && !types.contains(&ty) {
            let list = match types {
                [only] => (*only).to_string(),
                [a, b] => format!("{a} or {b}"),
                [head @ .., last] => format!("{} or {last}", head.join(", ")),
                [] => String::new(),
            };
            bail!("{option} applies only to {list}, not {ty}");
        }
    }
    if ty == "cloudflare" {
        match args.sign_in {
            Some(AddSignIn::Token) if args.client_id.is_some() => {
                bail!("--client-id applies to --sign-in oauth, the browser sign-in")
            }
            Some(AddSignIn::Oauth) if args.account_id.is_some() => {
                bail!("--account-id applies to --sign-in token, an account-owned bootstrap token")
            }
            _ => {}
        }
        if args.client_id.is_some() && args.account_id.is_some() {
            bail!(
                "--client-id is for the browser sign-in and --account-id for a bootstrap token; \
                 give one"
            );
        }
    }
    if ty == "github"
        && (args.client_id.is_some() || args.oauth_app.is_some())
        && args.sign_in.is_some_and(|s| s != AddSignIn::Oauth)
    {
        bail!("--client-id and --oauth-app apply to --sign-in oauth");
    }
    if ty == "github"
        && args.client_id.is_some()
        && args.oauth_app.is_some_and(|a| a != AddOauthApp::Own)
    {
        bail!("--client-id applies to --oauth-app own, an app you registered");
    }
    Ok(())
}

/// Asks for a value, or fails naming the option when no one can answer.
struct Asker {
    interactive: bool,
    kind: &'static str,
}

impl Asker {
    /// A required value: the option's, else asked for.
    fn required(
        &self,
        given: Option<String>,
        option: &str,
        prompt: &str,
        default: Option<String>,
        check: fn(&str) -> Result<(), String>,
    ) -> anyhow::Result<String> {
        if let Some(value) = given {
            let value = value.trim().to_string();
            check(&value).map_err(|e| anyhow::anyhow!("{option}: {e}"))?;
            return Ok(value);
        }
        if !self.interactive {
            let value = default.with_context(|| {
                format!(
                    "{} needs {option} ({prompt}), or run this in a terminal to be asked",
                    self.kind
                )
            })?;
            check(&value).map_err(|e| anyhow::anyhow!("{option}: {e}"))?;
            return Ok(value);
        }
        let mut input = dialoguer::Input::<String>::new()
            .with_prompt(prompt)
            .validate_with(|v: &String| check(v.trim()));
        if let Some(default) = default {
            input = input.default(default);
        }
        Ok(input.interact_text_on(&Term::stderr())?.trim().to_string())
    }

    /// An optional value: the option's, else asked for when someone can
    /// answer (Enter leaves it out).
    fn optional(
        &self,
        given: Option<String>,
        prompt: &str,
        check: fn(&str) -> Result<(), String>,
    ) -> anyhow::Result<Option<String>> {
        if let Some(value) = given {
            let value = value.trim().to_string();
            check(&value).map_err(|e| anyhow::anyhow!("{prompt}: {e}"))?;
            return Ok(Some(value));
        }
        if !self.interactive {
            return Ok(None);
        }
        let value = dialoguer::Input::<String>::new()
            .with_prompt(format!("{prompt} (Enter to leave out)"))
            .allow_empty(true)
            .validate_with(|v: &String| match v.trim() {
                "" => Ok(()),
                v => check(v),
            })
            .interact_text_on(&Term::stderr())?;
        Ok(Some(value.trim().to_string()).filter(|v| !v.is_empty()))
    }
}

fn region(value: &str) -> Result<(), String> {
    check_region_name(value).map_err(|e| format!("{e:#}"))
}

fn start_url(value: &str) -> Result<(), String> {
    if value.starts_with("https://") && value.len() > "https://".len() {
        Ok(())
    } else {
        Err("the portal URL starts with https://, e.g. https://acme.awsapps.com/start".into())
    }
}

fn github_username(value: &str) -> Result<(), String> {
    omnifob_core::config::check_login(value)
}

fn not_blank(value: &str) -> Result<(), String> {
    if value.is_empty() {
        Err("must not be empty".into())
    } else {
        Ok(())
    }
}

fn anything(_: &str) -> Result<(), String> {
    Ok(())
}

/// The integration's keys, from the options and answers.
fn keys(
    kind: Kind,
    args: &mut AddArgs,
    ask: &Asker,
) -> anyhow::Result<Vec<(&'static str, NewValue)>> {
    let mut keys: Vec<(&'static str, NewValue)> = Vec::new();
    let mut push = |key: &'static str, value: Option<String>| {
        if let Some(value) = value {
            keys.push((key, value.into()));
        }
    };
    match kind {
        Kind::Type("aws-sso") => {
            let url = ask.required(
                args.start_url.take(),
                "--start-url",
                "AWS access portal URL",
                None,
                start_url,
            )?;
            let from_url = omnifob_core::import::portal_region(&url);
            let sso_region = ask.required(
                args.sso_region.take(),
                "--sso-region",
                "Region IAM Identity Center runs in",
                from_url,
                region,
            )?;
            args.start_url = Some(url.clone());
            push("start_url", Some(url));
            push("sso_region", Some(sso_region));
            push(
                "region",
                ask.optional(args.region.take(), "Region exported as AWS_REGION", region)?,
            );
        }
        Kind::Type("aws-login") => {
            push(
                "login_region",
                Some(ask.required(
                    args.login_region.take(),
                    "--login-region",
                    "Region to sign in through",
                    None,
                    region,
                )?),
            );
            push("region", args.region.take());
        }
        Kind::Type("aws-iam") => {
            push(
                "region",
                ask.optional(args.region.take(), "Region for STS and AWS_REGION", region)?,
            );
            push(
                "mfa_serial",
                ask.optional(args.mfa_serial.take(), "MFA device ARN", anything)?,
            );
        }
        Kind::Type("gcp") => {
            if !args.projects.is_empty() {
                keys.push(("projects", NewValue::Strings(args.projects.clone())));
            }
        }
        Kind::Type("azure") => push("tenant", args.tenant.take()),
        Kind::Type("github") => {
            // The account git names globally (not repo-local `.git/config`,
            // which an untrusted repository could control) is the likely one.
            let mut git = std::process::Command::new("git");
            git.args([
                "config",
                "--global",
                "--includes",
                "--get",
                "credential.https://github.com.username",
            ]);
            let from_git = process::run(&mut git, None, process::Limits::PROBE)
                .ok()
                .and_then(process::Finished::success)
                .map(|o| String::from_utf8_lossy(&o).trim().to_string())
                .filter(|u| !u.is_empty() && github_username(u).is_ok());
            push(
                "username",
                Some(ask.required(
                    args.username.take(),
                    "--username",
                    "GitHub username",
                    from_git,
                    github_username,
                )?),
            );
            let (sign_in, oauth_app) = match (args.sign_in, args.oauth_app) {
                (Some(s), app) => (s, app),
                (None, Some(app)) => (AddSignIn::Oauth, Some(app)),
                (None, None) if args.client_id.is_some() => {
                    (AddSignIn::Oauth, Some(AddOauthApp::Own))
                }
                (None, None) if ask.interactive => {
                    let picked = ask_choice(
                        "Add a GitHub account",
                        "How does this account sign in?",
                        GITHUB_SIGN_INS,
                        Some(0),
                    )?;
                    match picked {
                        0 => (AddSignIn::Oauth, None),
                        1 => (AddSignIn::Oauth, Some(AddOauthApp::GitCredentialManager)),
                        2 => (AddSignIn::Oauth, Some(AddOauthApp::Own)),
                        _ => (AddSignIn::Token, None),
                    }
                }
                (None, None) => (AddSignIn::Oauth, None),
            };
            if sign_in != AddSignIn::Oauth {
                push("sign_in", Some(sign_in.as_str().into()));
            }
            // GitHub CLI's app is the default; `client_id` requires
            // `oauth_app = "own"`.
            let oauth_app = oauth_app
                .or_else(|| args.client_id.is_some().then_some(AddOauthApp::Own))
                .filter(|app| *app != AddOauthApp::GithubCli);
            push("oauth_app", oauth_app.map(|app| app.as_str().into()));
            push("client_id", args.client_id.take());
        }
        Kind::Type("cloudflare") => {
            let sign_in = match args.sign_in {
                Some(sign_in) => sign_in,
                None if args.account_id.is_some() => AddSignIn::Token,
                None if args.client_id.is_some() || !ask.interactive => AddSignIn::Oauth,
                None => {
                    let picked = ask_choice(
                        "Add Cloudflare",
                        "How does fob sign in to Cloudflare?",
                        CLOUDFLARE_SIGN_INS,
                        Some(0),
                    )?;
                    if picked == 0 {
                        AddSignIn::Oauth
                    } else {
                        AddSignIn::Token
                    }
                }
            };
            if sign_in == AddSignIn::Token {
                push("sign_in", Some("token".into()));
                let account_owned = args.account_id.is_some()
                    || (ask.interactive
                        && ask_choice(
                            "Add Cloudflare",
                            "Who owns the bootstrap token?",
                            BOOTSTRAP_OWNERS,
                            Some(0),
                        )? == 1);
                if account_owned {
                    push(
                        "account_id",
                        Some(ask.required(
                            args.account_id.take(),
                            "--account-id",
                            "Cloudflare account ID",
                            None,
                            not_blank,
                        )?),
                    );
                }
            } else {
                if args.client_id.is_none() && ask.interactive {
                    let p = ui::Palette::detect();
                    eprintln!(
                        "  {}A browser sign-in needs an OAuth client registered in your Cloudflare \
                         account once; docs/guides/cloudflare.md#the-oauth-client shows how{}",
                        p.muted(),
                        p.reset(),
                    );
                }
                push(
                    "client_id",
                    Some(ask.required(
                        args.client_id.take(),
                        "--client-id",
                        "OAuth client ID",
                        None,
                        not_blank,
                    )?),
                );
            }
        }
        Kind::Type(other) => unreachable!("no keys for {other}"),
        Kind::Token(preset) => {
            push("preset", Some(preset.name.into()));
            let mut vars: Vec<(String, String)> = Vec::new();
            for var in &args.vars {
                let (name, value) = var
                    .split_once('=')
                    .with_context(|| format!("--var {var}: write it as NAME=VALUE"))?;
                let name = name.trim().to_string();
                if vars.iter().any(|(existing, _)| existing == &name) {
                    bail!("--var {name} was given more than once");
                }
                vars.push((name, value.to_string()));
            }
            // A preset that checks the token with a variable as the user
            // (Upstash's email) needs it.
            if let Some(token::Verify {
                scheme: AuthScheme::Basic { user_var },
                ..
            }) = preset.verify
                && !vars.iter().any(|(name, _)| name == user_var)
            {
                let value = ask.required(
                    None,
                    &format!("--var {user_var}=..."),
                    user_var,
                    None,
                    not_blank,
                )?;
                vars.push((user_var.to_string(), value));
            }
            if !vars.is_empty() {
                keys.push(("vars", NewValue::Map(vars)));
            }
        }
    }
    Ok(keys)
}

impl App {
    /// `fob add`: works out the kind, name and keys, writes the integration
    /// (or prints it), and signs in when asked.
    pub(crate) async fn add(&mut self, mut args: AddArgs) -> anyhow::Result<()> {
        let interactive = interactive();
        let requested = match args.kind.take() {
            Some(kind) => Some(RequestedKind::parse(&kind)?),
            None => None,
        };
        if !interactive {
            if matches!(requested, Some(RequestedKind::Aws)) {
                bail!(
                    "name the AWS sign-in type directly: {}, or run `fob add aws` in a terminal to pick one",
                    aws_commands_list()
                );
            }
            if requested.is_none() {
                bail!(
                    "name the type or token preset to add, e.g. `fob add gcp` or `fob add hetzner`, \
                     or run this in a terminal to pick one; types: {}; token presets: {}",
                    concrete_kind_names(),
                    preset_names()
                );
            }
        }
        // A name given up front is checked before any question or picker.
        if let Some(name) = &args.name {
            self.check_new_name(name)?;
        }
        let kind = match requested {
            Some(RequestedKind::Kind(kind)) => kind,
            Some(RequestedKind::Aws) => pick_aws_kind()?,
            None => match pick_kind()? {
                PickEntry::Aws => pick_aws_kind()?,
                PickEntry::Kind(kind) => kind,
            },
        };
        check_options(kind, &args)?;
        let ask = Asker {
            interactive,
            kind: kind.type_name(),
        };
        let keys = keys(kind, &mut args, &ask)?;
        let name = match args.name.take() {
            Some(name) => name,
            None => self.new_name(kind.suggested_name(args.start_url.as_deref()), interactive)?,
        };

        if args.print {
            let table = integration_toml(&name, kind.type_name(), &keys);
            Config::parse(&table).context("the new integration does not make a valid config")?;
            print!("{table}");
            return Ok(());
        }
        let edit = FileEdit::config()?;
        let path = edit.path().to_path_buf();
        let text = add_integration(edit.text(), &name, kind.type_name(), &keys)?;
        self.config = edit.save_config(&text)?;
        let provider = self
            .config
            .integrations
            .get(&name)
            .map(provider_name)
            .unwrap_or_else(|| kind.type_name().to_string());
        login_ui::print_added(&name, &provider, kind.type_name(), &path);

        let sign_in = args.login
            || (interactive
                && dialoguer::Confirm::new()
                    .with_prompt(format!("Sign in to '{name}' now?"))
                    .default(true)
                    .interact_on(&Term::stderr())?);
        if sign_in {
            self.login(&name, false, false, false, false, false).await?;
            self.sync(std::slice::from_ref(&name), false, false).await?;
        } else {
            login_ui::print_login_hint(&name);
        }
        Ok(())
    }

    fn check_new_name(&self, name: &str) -> anyhow::Result<()> {
        check_integration_name(name)?;
        if self.config.integrations.contains_key(name) {
            bail!("an integration named '{name}' already exists");
        }
        Ok(())
    }

    /// The suggested name when it is free and no one can be asked; else
    /// asks, offering it.
    fn new_name(&self, suggested: String, interactive: bool) -> anyhow::Result<String> {
        if !interactive {
            return match self.check_new_name(&suggested) {
                Ok(()) => Ok(suggested),
                Err(e) => Err(e.context("name the integration: `fob add <type> <name>`")),
            };
        }
        let taken = |name: &str| self.config.integrations.contains_key(name);
        let mut default = suggested.clone();
        let mut n = 1;
        while taken(&default) {
            n += 1;
            default = format!("{suggested}-{n}");
        }
        let name = dialoguer::Input::<String>::new()
            .with_prompt("Name (the first part of its profile ids)")
            .default(default)
            .validate_with(|v: &String| self.check_new_name(v.trim()).map_err(|e| e.to_string()))
            .interact_text_on(&Term::stderr())?;
        Ok(name.trim().to_string())
    }
}

/// What the screen says when a question of `fob add` is left unanswered.
const NOTHING_ADDED: &str = "Cancelled; nothing was added.";

/// Asks `question` with a few fixed answers, each a name and what it means,
/// and returns the index of the one picked. The answer stays on screen.
/// Asks a question with a few fixed `answers`, each a name and what it means.
/// `default` is the one fob uses when nobody is asked.
fn ask_choice(
    title: &str,
    question: &str,
    answers: &[(&str, &str)],
    default: Option<usize>,
) -> anyhow::Result<usize> {
    let choices: Vec<Choice> = answers
        .iter()
        .enumerate()
        .map(|(i, (name, help))| {
            let tag = if default == Some(i) { "default" } else { "" };
            Choice::new(*name).detail(tag).help(*help)
        })
        .collect();
    let picked = Picker {
        title,
        prompt: question,
        enter: "pick",
        search: false,
        start: default,
        sorts: Vec::new(),
    }
    .pick(&choices)?
    .ok_or_else(|| ui::cancelled(NOTHING_ADDED))?;
    ui::print_answer(question, answers[picked].0);
    Ok(picked)
}

/// One row in the top-level `fob add` picker.
#[derive(Clone, Copy)]
enum PickEntry {
    Aws,
    Kind(Kind),
}

struct TopLevelRow {
    entry: PickEntry,
    label: &'static str,
    detail: String,
    keywords: String,
    tint: Option<Tint>,
}

impl TopLevelRow {
    fn is_token(&self) -> bool {
        matches!(self.entry, PickEntry::Kind(Kind::Token(_)))
    }
}

/// Builds the top-level `fob add` picker rows: one AWS row searchable by method,
/// the other integration types, and the token presets.
fn top_level_rows() -> Vec<TopLevelRow> {
    let aws_keywords = format!(
        "console sign-in {}",
        AWS_METHODS
            .iter()
            .map(|m| m.kind)
            .collect::<Vec<_>>()
            .join(" ")
    );
    let mut rows = vec![TopLevelRow {
        entry: PickEntry::Aws,
        label: "AWS",
        detail: "Identity Center · console · IAM user".to_string(),
        keywords: aws_keywords,
        tint: kind_tint("aws"),
    }];
    rows.extend(OTHER_KINDS.iter().map(|other| TopLevelRow {
        entry: PickEntry::Kind(Kind::Type(other.kind)),
        label: other.label,
        detail: other.detail.to_string(),
        keywords: other.keywords.to_string(),
        tint: kind_tint(other.kind),
    }));
    rows.extend(token::PRESETS.iter().map(|p| TopLevelRow {
        entry: PickEntry::Kind(Kind::Token(p)),
        label: p.title,
        detail: format!("token · {}", p.name),
        keywords: format!("preset {}", p.name),
        tint: None,
    }));
    rows
}

fn top_level_sorts(rows: &[TopLevelRow]) -> Vec<Sort> {
    vec![
        Sort::by_key("name", rows, |row| row.label.to_lowercase()),
        Sort::by_key("type", rows, |row| {
            (row.is_token(), row.label.to_lowercase())
        }),
    ]
}

/// Asks which AWS sign-in method to configure and returns its concrete type.
fn pick_aws_kind() -> anyhow::Result<Kind> {
    let answers: Vec<(&str, &str)> = AWS_METHODS.iter().map(|m| (m.name, m.help)).collect();
    let picked = ask_choice("Add AWS", "How do you sign in to AWS?", &answers, None)?;
    Ok(Kind::Type(AWS_METHODS[picked].kind))
}

/// Lets the user pick the provider, type or token preset to add.
fn pick_kind() -> anyhow::Result<PickEntry> {
    const QUESTION: &str = "What do you want to add?";
    let rows = top_level_rows();
    let choices: Vec<Choice> = rows
        .iter()
        .map(|row| {
            Choice::new(row.label)
                .detail(&row.detail)
                .keywords(&row.keywords)
                .tint(row.tint)
        })
        .collect();
    let picked = Picker {
        title: "Add an integration",
        prompt: QUESTION,
        enter: "add",
        search: true,
        start: None,
        sorts: top_level_sorts(&rows),
    }
    .pick(&choices)?
    .ok_or_else(|| ui::cancelled(NOTHING_ADDED))?;
    ui::print_answer(QUESTION, rows[picked].label);
    Ok(rows[picked].entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> AddArgs {
        AddArgs::default()
    }

    const NO_ONE: Asker = Asker {
        interactive: false,
        kind: "aws-sso",
    };

    #[test]
    fn answers_are_all_explained_within_80_columns() {
        let aws: Vec<_> = AWS_METHODS.iter().map(|m| (m.name, m.help)).collect();
        for answers in [&aws, GITHUB_SIGN_INS, CLOUDFLARE_SIGN_INS, BOOTSTRAP_OWNERS] {
            for (name, help) in answers {
                assert!(help.ends_with('.'), "{name}: {help}");
                assert!(ui::width(help) <= 78, "{name}: {}", ui::width(help));
            }
        }
    }

    #[test]
    fn kinds_are_types_or_presets() {
        assert!(matches!(
            RequestedKind::parse("aws").unwrap(),
            RequestedKind::Aws
        ));
        assert!(matches!(
            RequestedKind::parse("aws-sso").unwrap(),
            RequestedKind::Kind(Kind::Type("aws-sso"))
        ));
        assert!(matches!(
            RequestedKind::parse("aws-login").unwrap(),
            RequestedKind::Kind(Kind::Type("aws-login"))
        ));
        assert!(matches!(
            RequestedKind::parse("aws-iam").unwrap(),
            RequestedKind::Kind(Kind::Type("aws-iam"))
        ));
        assert!(matches!(
            RequestedKind::parse("hetzner").unwrap(),
            RequestedKind::Kind(Kind::Token(p)) if p.name == "hetzner"
        ));
        assert!(matches!(
            RequestedKind::parse("github").unwrap(),
            RequestedKind::Kind(Kind::Type("github"))
        ));
        for (kind, hint) in [
            ("token", "name the provider's preset"),
            ("command", "by hand"),
            ("unknown", "unknown type 'unknown'"),
        ] {
            let err = RequestedKind::parse(kind).err().unwrap().to_string();
            assert!(err.contains(hint), "{kind}: {err}");
        }
    }

    #[test]
    fn top_level_picker_groups_aws_and_maps_presets() {
        let rows = top_level_rows();
        assert_eq!(rows.len(), 1 + OTHER_KINDS.len() + token::PRESETS.len());
        assert!(matches!(rows[0].entry, PickEntry::Aws));
        // Searchable by each AWS method name and type.
        let searchable =
            format!("{} {} {}", rows[0].label, rows[0].detail, rows[0].keywords).to_lowercase();
        for term in [
            "aws",
            "aws-sso",
            "aws-login",
            "aws-iam",
            "identity center",
            "console sign-in",
            "iam user",
        ] {
            assert!(
                searchable.contains(term),
                "missing {term:?} in {searchable:?}"
            );
        }
        assert!(rows[0].tint.is_some());
        // Non-AWS types and token presets sit right after the single AWS row.
        for (offset, other) in OTHER_KINDS.iter().enumerate() {
            assert!(
                matches!(rows[1 + offset].entry, PickEntry::Kind(Kind::Type(k)) if k == other.kind),
                "unexpected row at {}",
                1 + offset
            );
            assert!(rows[1 + offset].tint.is_some());
        }
        for (offset, preset) in token::PRESETS.iter().enumerate() {
            let index = 1 + OTHER_KINDS.len() + offset;
            assert!(
                matches!(rows[index].entry, PickEntry::Kind(Kind::Token(p)) if p.name == preset.name),
                "unexpected preset row at {index}"
            );
        }
        // Default sort is alphabetical by name; Tab switches to type (cloud providers A-Z, then tokens A-Z).
        let sorts = top_level_sorts(&rows);
        assert_eq!(sorts.len(), 2);
        // Completion candidates include `aws` plus all concrete types without duplicates.
        let completion = completion_kinds();
        assert_eq!(completion[0].0, "aws");
        assert_eq!(completion.len(), 1 + AWS_METHODS.len() + OTHER_KINDS.len());
        for method in AWS_METHODS {
            assert!(completion.iter().any(|(k, _)| *k == method.kind));
        }
    }

    #[test]
    fn options_for_another_type_are_refused() {
        let mut a = args();
        a.tenant = Some("contoso".into());
        let err = check_options(Kind::Type("gcp"), &a)
            .unwrap_err()
            .to_string();
        assert_eq!(err, "--tenant applies only to azure, not gcp");
        // Cloudflare's sign-in modes take their own options.
        for (sign_in, client_id, account_id, message) in [
            (
                Some(AddSignIn::Token),
                Some("x"),
                None,
                "--client-id applies to --sign-in oauth",
            ),
            (
                Some(AddSignIn::Oauth),
                None,
                Some("abc"),
                "applies to --sign-in token",
            ),
            (None, Some("x"), Some("abc"), "give one"),
        ] {
            let mut a = args();
            a.sign_in = sign_in;
            a.client_id = client_id.map(str::to_string);
            a.account_id = account_id.map(str::to_string);
            let err = check_options(Kind::Type("cloudflare"), &a)
                .unwrap_err()
                .to_string();
            assert!(err.contains(message), "{err}");
        }
        let mut a = args();
        a.region = Some("eu-west-1".into());
        assert!(check_options(Kind::Type("aws-iam"), &a).is_ok());
    }

    #[test]
    fn keys_come_from_the_options() {
        // A regional portal URL gives the Region it runs in.
        let mut a = args();
        a.start_url = Some("https://ssoins-1111aaaa2222bbbb.portal.eu-west-1.app.aws".into());
        let written = keys(Kind::Type("aws-sso"), &mut a, &NO_ONE).unwrap();
        let text = integration_toml("x", "aws-sso", &written);
        assert!(text.contains("sso_region = \"eu-west-1\"\n"), "{text}");
        assert!(!text.contains("\nregion"), "{text}");

        // An awsapps.com URL does not, so the option is needed.
        let mut a = args();
        a.start_url = Some("https://acme.awsapps.com/start".into());
        let err = keys(Kind::Type("aws-sso"), &mut a, &NO_ONE).unwrap_err();
        assert!(err.to_string().contains("--sso-region"), "{err}");

        let mut a = args();
        a.account_id = Some("0123456789abcdef0123456789abcdef".into());
        let ask = Asker {
            interactive: false,
            kind: "cloudflare",
        };
        // `--account-id` alone means an account-owned bootstrap token.
        let written = keys(Kind::Type("cloudflare"), &mut a, &ask).unwrap();
        let text = integration_toml("cf", "cloudflare", &written);
        assert!(
            text.contains("type = \"cloudflare\"\nsign_in = \"token\"\naccount_id = "),
            "{text}"
        );
        // A client ID means the browser sign-in, the default, so no sign_in.
        let mut a = args();
        a.client_id = Some("client-1".into());
        let written = keys(Kind::Type("cloudflare"), &mut a, &ask).unwrap();
        let text = integration_toml("cf", "cloudflare", &written);
        assert!(
            text.contains("type = \"cloudflare\"\nclient_id = \"client-1\""),
            "{text}"
        );
        // Without a terminal and without a client ID, the browser sign-in
        // cannot be set up.
        let err = keys(Kind::Type("cloudflare"), &mut args(), &ask).unwrap_err();
        assert!(err.to_string().contains("--client-id"), "{err}");

        // Upstash checks its key with the account email, so it is required.
        let upstash = Kind::parse("upstash").unwrap();
        let ask = Asker {
            interactive: false,
            kind: "token",
        };
        let err = keys(upstash, &mut args(), &ask).unwrap_err();
        assert!(err.to_string().contains("--var UPSTASH_EMAIL"), "{err}");
        let mut a = args();
        a.vars = vec!["UPSTASH_EMAIL=me@example.com".into()];
        let written = keys(upstash, &mut a, &ask).unwrap();
        let text = integration_toml("upstash", "token", &written);
        assert!(
            text.contains("preset = \"upstash\"\nvars = { UPSTASH_EMAIL = \"me@example.com\" }"),
            "{text}"
        );
    }

    #[test]
    fn suggested_names_follow_the_kind() {
        assert_eq!(
            Kind::Type("aws-sso").suggested_name(Some("https://acme.awsapps.com/start")),
            "acme"
        );
        assert_eq!(Kind::Type("gcp").suggested_name(None), "google");
        assert_eq!(Kind::parse("fly").unwrap().suggested_name(None), "fly");
    }
}
