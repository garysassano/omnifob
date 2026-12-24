//! The `fob` / `omnifob` command line.
//!
//! `main` parses the command line and hands each command to a method of
//! `App`, which holds the config and the discovered profiles. The commands
//! live in modules named after them.

mod add;
mod agent;
mod browser;
mod cargo_credential;
mod cli;
mod clipboard;
mod console;
mod exec;
mod files;
mod gh;
mod git_credential;
mod import_export;
mod logging;
mod login;
mod login_ui;
mod passphrase;
mod picker;
mod remove;
mod rename;
mod renew;
mod shell;
mod skill;
mod status;
mod sync;
mod templates;
mod ui;

use std::io::IsTerminal;
use std::process::ExitCode;

use anyhow::bail;
use clap::{CommandFactory, FromArgMatches};
use dialoguer::console::Term;
use jiff::Timestamp;
use omnifob_core::history::{self, History};
use omnifob_core::profile::ProfileCache;
use omnifob_core::providers;
use omnifob_core::{Config, Error, paths};

use crate::cli::{
    Cli, CloudflareCommand, Command, ConfigCommand, CredsFormat, DiscoverCommand, ExportCommand,
    ImportCommand, VaultCommand,
};
use crate::exec::{creds_output, exec, expiry_note};
use crate::import_export::{
    DiscoverOutput, discover_aws, export_aws_config, export_gcp_adc, import_aws,
};
use crate::shell::Shell;

/// Exit status returned by non-`exec` commands when sign-in is required
/// (`Code::LoginRequired`), so scripts can distinguish it from general errors
/// (exit 1) without parsing stderr. `fob exec` keeps exit 125 per `env`'s
/// convention so child exit codes 1..=124 remain unambiguous.
pub(crate) const EXIT_LOGIN_REQUIRED: u8 = 3;

/// The variables by which fob recognises a coding agent, for the end-to-end
/// tests, which clear them so they run alike under an agent.
#[doc(hidden)]
pub use agent::MARKERS as AGENT_MARKERS;

pub fn main() -> ExitCode {
    // Like other command-line tools, end quietly when the reader of stdout
    // goes away (`fob list | head`) instead of panicking on a broken pipe.
    #[cfg(unix)]
    // SAFETY: called first thing in main, before any thread exists.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // Before anything is taken from the environment: the fob it starts needs it.
    #[cfg(windows)]
    if let Some(code) = gh::run_as_shim() {
        return code;
    }
    // Before anything fob runs could inherit it.
    // SAFETY: no thread exists yet.
    unsafe { passphrase::take() };
    // Answers the shell's completion requests (COMPLETE=<shell>) and exits.
    config_for_completion();
    clap_complete::CompleteEnv::with_factory(command).complete();

    logging::init_logging();

    // Styled names and notes in fob's own output follow the same rule as
    // the log, so a coding agent in a terminal gets plain text.
    if !logging::colors_on_stderr() {
        dialoguer::console::set_colors_enabled_stderr(false);
    }
    if agent::active() {
        dialoguer::console::set_colors_enabled(false);
    }

    let cli = Cli::from_arg_matches(&command().get_matches()).unwrap_or_else(|e| e.exit());
    if cli.cargo_plugin && cli.command.is_some() {
        command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "--cargo-plugin cannot be used with a subcommand",
            )
            .exit();
    }
    if !cli.cargo_plugin && cli.command.is_none() {
        command()
            .error(
                clap::error::ErrorKind::MissingSubcommand,
                "a subcommand is required",
            )
            .exit();
    }
    if let Some(path) = &cli.config {
        // Through the variable, so every reader of the config (and `fob
        // renew`, which fob starts) uses the same file.
        let path = std::path::absolute(path).unwrap_or_else(|_| path.clone());
        let _ = CONFIG_FLAG.set(path.clone());
        // SAFETY: no other thread exists yet; the runtime starts below.
        unsafe { std::env::set_var("OMNIFOB_CONFIG", path) };
    }
    // One thread: concurrent work (`fob check`, `fob sync`) is all waiting
    // on the network, and a worker per core would only cost start-up time.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("starting the async runtime");
    // `fob exec` fails with 125 whatever went wrong before the command ran,
    // a config that does not load included, as `env` does. Other commands
    // return 3 when sign-in is required (`Code::LoginRequired`), else 1.
    let is_exec = matches!(cli.command, Some(Command::Exec { .. }));
    // Boxed: `run` holds every command's future, which in a debug build is
    // large enough to matter on the main thread's stack (see `build.rs`).
    let mut hints = LoginHints::default();
    match runtime.block_on(Box::pin(run(cli, &mut hints))) {
        Ok(code) => {
            #[cfg(windows)]
            if let Some(code) = exec::WHOLE_EXIT_CODE.get() {
                std::process::exit(*code);
            }
            code
        }
        Err(e) => {
            if was_cancelled(&e) {
                return ExitCode::from(CANCELLED);
            }
            report(&e, &hints);
            if is_exec {
                ExitCode::from(exec::FOB_FAILED)
            } else if classify(&e, &hints).0 == omnifob_core::Code::LoginRequired {
                ExitCode::from(EXIT_LOGIN_REQUIRED)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// The exit code after the person left a screen, as after `Ctrl+C`.
const CANCELLED: u8 = 130;

/// Whether the person left a screen, which has said so already.
fn was_cancelled(e: &anyhow::Error) -> bool {
    e.is::<ui::Cancelled>() && interactive()
}

/// Prints a failure for the person, and under an agent (or with
/// `OMNIFOB_ERROR_FORMAT=json`) a last line for programs: `fob-error: ` and
/// JSON with the failure's `code`, its `message` and the values that go with
/// the code, such as the command to `run`.
fn report(e: &anyhow::Error, hints: &LoginHints) {
    eprintln!("fob: {e:#}");
    if agent::active()
        || std::env::var("OMNIFOB_ERROR_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"))
    {
        eprintln!("fob-error: {}", error_json(e, hints));
    }
}

/// A failure as JSON: `code`, `message`, and the code's values.
fn error_json(e: &anyhow::Error, hints: &LoginHints) -> serde_json::Value {
    let (code, details) = classify(e, hints);
    // The values first, so `code` and `message` are always the error's own,
    // whatever an error names its values.
    let mut object = details;
    object.insert("code".into(), code.as_str().into());
    object.insert("message".into(), format!("{e:#}").into());
    object.into()
}

/// Whether each configured integration supports two-step login (`--start` and
/// `--wait`), derived from the command's loaded config so error reporting
/// never reloads the config file and stays consistent with the snapshot used.
#[derive(Default)]
pub(crate) struct LoginHints(std::collections::HashMap<String, bool>);

impl LoginHints {
    pub(crate) fn from_config(config: &Config) -> Self {
        let map = config
            .integrations
            .iter()
            .map(|(name, integration)| (name.clone(), integration_two_step(integration)))
            .collect();
        Self(map)
    }

    fn two_step(&self, name: &str) -> Option<bool> {
        self.0.get(name).copied()
    }
}

/// Whether `fob login <name> --start` and `--wait` can sign `integration` in.
/// A GitHub OAuth app of the account's own not registered yet is not: that
/// takes the user's terminal.
fn integration_two_step(integration: &omnifob_core::Integration) -> bool {
    match integration {
        omnifob_core::Integration::GitHub(c)
            if c.sign_in == omnifob_core::config::GitHubSignIn::Oauth
                && omnifob_core::providers::github::client_id(c).is_none() =>
        {
            false
        }
        integration => login::is_two_step(integration),
    }
}

/// [`omnifob_core::classify`], with what an agent needs to act on a
/// needed login: whether `fob login --start` and `--wait` can sign the
/// integration in (`two_step`), and then the commands (`start`, `wait`).
pub(crate) fn classify(
    e: &anyhow::Error,
    hints: &LoginHints,
) -> (
    omnifob_core::Code,
    serde_json::Map<String, serde_json::Value>,
) {
    let (code, mut details) = omnifob_core::classify(e);
    if code == omnifob_core::Code::LoginRequired
        && let Some(name) = details
            .get("integration")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        && let Some(two_step) = hints.two_step(&name)
    {
        details.insert("two_step".into(), two_step.into());
        if two_step {
            details.insert(
                "start".into(),
                format!("fob login {name} --start --json").into(),
            );
            details.insert("wait".into(), format!("fob login {name} --wait").into());
        }
    }
    (code, details)
}

/// The command line, named after the binary that was run (`fob` or `omnifob`),
/// so help, errors and `--version` say what the user typed.
fn command() -> clap::Command {
    match bin_name() {
        "omnifob" => Cli::command().name("omnifob").bin_name("omnifob"),
        _ => Cli::command(),
    }
}

/// The config named with `--config`, as an absolute path, for the commands
/// fob writes into other tools' files.
pub(crate) static CONFIG_FLAG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// The config in use. Its path goes into JSON, which holds only Unicode: into
/// what commands print, and into the synced profiles to say whose they are.
fn config_file() -> anyhow::Result<std::path::PathBuf> {
    let file = paths::config_file()?;
    if file.to_str().is_none() {
        let shown = file.display().to_string();
        return Err(omnifob_core::Coded::new(
            omnifob_core::Code::ConfigInvalid,
            format!("the path of the config file {shown} is not valid Unicode; rename or move it"),
        )
        .with("path", shown)
        .into());
    }
    Ok(file)
}

/// Fails when `file` was named with `--config` or `OMNIFOB_CONFIG` and is
/// not there: taken for an empty config, a mistyped path would drop the
/// profiles synced from it. The default file may be missing before first use.
fn check_named_config(file: &std::path::Path) -> anyhow::Result<()> {
    // `--config` sets the variable too.
    if std::env::var_os("OMNIFOB_CONFIG").is_none_or(|v| v.is_empty())
        || !matches!(std::fs::metadata(file), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    let source = if CONFIG_FLAG.get().is_some() {
        ""
    } else {
        ", which OMNIFOB_CONFIG names,"
    };
    Err(omnifob_core::Coded::new(
        omnifob_core::Code::ConfigInvalid,
        format!(
            "the config file {}{source} does not exist; correct the path, or create the file with `fob add`",
            file.display()
        ),
    )
    .with("path", file.display().to_string())
    .into())
}

/// The name fob was run as: `omnifob`, or else `fob`.
pub(crate) fn bin_name() -> &'static str {
    let invoked = std::env::args_os()
        .next()
        .map(std::path::PathBuf::from)
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()));
    match invoked.as_deref() {
        Some("omnifob") => "omnifob",
        _ => "fob",
    }
}

/// "1 profile", "2 profiles".
pub(crate) fn profiles_count(n: usize) -> String {
    if n == 1 {
        "1 profile".to_string()
    } else {
        format!("{n} profiles")
    }
}

/// Points `OMNIFOB_CONFIG` at the `--config` of the command line a shell
/// asks completions for (`COMPLETE=<shell> fob -- fob --config x exec <TAB>`),
/// so candidates come from that config.
fn config_for_completion() {
    if std::env::var_os("COMPLETE").is_none_or(|v| v.is_empty() || v == "0") {
        return;
    }
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let Some(start) = args.iter().position(|a| a == "--") else {
        return;
    };
    // The words of the line: the program, global options, then the command.
    let mut words = args[start + 1..].iter().skip(1);
    let mut config = None;
    while let Some(word) = words.next() {
        let text = word.to_string_lossy();
        if text == "--config" {
            config = words.next().cloned();
        } else if let Some(path) = text.strip_prefix("--config=") {
            config = Some(path.into());
        } else if !text.starts_with('-') {
            break;
        }
    }
    if let Some(path) = config.filter(|p| !p.is_empty()) {
        let path = std::path::PathBuf::from(path);
        let path = std::path::absolute(&path).unwrap_or(path);
        // SAFETY: called from main before any thread exists.
        unsafe { std::env::set_var("OMNIFOB_CONFIG", path) };
    }
}

/// Whether someone can answer prompts: a terminal, and not an agent (some
/// harnesses give commands a terminal no one watches).
fn interactive() -> bool {
    !agent::active() && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

pub(crate) fn stdout_interactive() -> bool {
    !agent::active() && std::io::stdout().is_terminal()
}

struct App {
    config: Config,
    /// The profiles there are: what was synced, as the config has it now.
    cache: ProfileCache,
    /// What was synced, as `profiles.json` has it, for writing it and for
    /// cleaning up after profiles that are gone.
    stored: ProfileCache,
    /// The command's name, for the audit log.
    command: &'static str,
}

/// The library's context as the environment describes it, with the
/// passphrase that is no longer in the environment.
fn context_builder() -> omnifob_core::context::ContextBuilder {
    omnifob_core::Context::builder_from_env()
        .vault_passphrase(passphrase::get().map(str::to_string))
        .agent(agent::context_agent())
}

async fn run(cli: Cli, hints: &mut LoginHints) -> anyhow::Result<ExitCode> {
    if cli.cargo_plugin {
        // Cargo owns stdin and stdout for its JSON protocol; never prompt.
        if context_builder().build().install().is_err() {
            tracing::debug!("the library's context was already chosen");
        }
        return cargo_credential::run(cli.config.as_deref()).await;
    }
    let command = cli.command.expect("checked in main");
    // The library's context for the whole process: the standard files,
    // keychain and endpoints from the environment, one HTTP client for
    // this runtime, and a terminal prompt for MFA codes when someone can
    // answer. Nothing has used the library yet, so the install takes.
    let mut context = context_builder();
    if interactive() {
        context = context
            .mfa_prompt(|serial| {
                Ok(dialoguer::Input::<String>::new()
                    .with_prompt(format!("MFA code for {serial}"))
                    .interact_text_on(&Term::stderr())?)
            })
            .passphrase_prompt(|request| {
                let vault = request.vault.display();
                let mut prompt = dialoguer::Password::new();
                if request.new {
                    eprintln!(
                        "fob: creating an encrypted vault in {vault}; it opens only with this passphrase, which omnifob cannot recover"
                    );
                    prompt = prompt
                        .with_prompt("New vault passphrase")
                        .with_confirmation("Repeat it", "the passphrases differ");
                } else {
                    prompt = prompt.with_prompt(format!("Passphrase for the vault in {vault}"));
                }
                Ok(prompt.interact_on(&Term::stderr())?)
            });
    }
    if context.build().install().is_err() {
        tracing::debug!("the library's context was already chosen");
    }
    // Commands that need neither the config nor the profiles, so a broken
    // config.toml or profiles.json does not break every new shell's
    // `fob activate`, or `fob unuse`.
    match &command {
        Command::Activate { shell } => {
            print!("{}", shell::activate(*shell, bin_name()));
            return Ok(ExitCode::SUCCESS);
        }
        Command::Shim { tool, dir, force } => {
            gh::shim(tool, dir.as_deref(), *force)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Vault(vault_cmd) => {
            let Some(dir) = omnifob_core::Context::current().vault_dir()? else {
                bail!(
                    "OMNIFOB_KEYRING is not set to encrypted-file; `fob vault` only applies to the encrypted-file vault"
                );
            };
            match vault_cmd {
                VaultCommand::Lock => {
                    let cleared = omnifob_core::store::vault::lock(&dir)?;
                    if cleared {
                        eprintln!("fob: locked the encrypted vault in {}", dir.display());
                    } else {
                        eprintln!(
                            "fob: the encrypted vault in {} had no cached key",
                            dir.display()
                        );
                    }
                }
                VaultCommand::Passwd => {
                    if agent::active() {
                        bail!(
                            "an agent cannot change the encrypted vault's passphrase; run `fob vault passwd` in a terminal"
                        );
                    }
                    if !interactive() {
                        bail!("changing the encrypted vault's passphrase needs a terminal");
                    }
                    use omnifob_core::store::vault::{Recovered, rekey};
                    // The current passphrase is asked (unless the key is
                    // cached) before the new one.
                    let rekeyed = rekey(&dir, || {
                        Ok(dialoguer::Password::new()
                            .with_prompt("New vault passphrase")
                            .with_confirmation("Repeat it", "the passphrases differ")
                            .interact_on(&Term::stderr())?)
                    })?;
                    match rekeyed.recovered {
                        Some(Recovered::RolledBack) => eprintln!(
                            "fob: an earlier `fob vault passwd` had stopped before it took effect, and was undone"
                        ),
                        Some(Recovered::RolledForward) => eprintln!(
                            "fob: an earlier `fob vault passwd` had stopped part-way, and was finished first"
                        ),
                        None => {}
                    }
                    eprintln!(
                        "fob: re-keyed {} secret(s) in {} ({} iterations)",
                        rekeyed.secrets,
                        dir.display(),
                        rekeyed.iterations
                    );
                    if passphrase::get().is_some() {
                        eprintln!(
                            "fob: OMNIFOB_VAULT_PASSPHRASE still holds the old passphrase; update it"
                        );
                    }
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        Command::Env {
            shell, unset: true, ..
        } => {
            let previous = std::env::var("OMNIFOB_VARS").unwrap_or_default();
            let previous: Vec<&str> = previous.split(',').filter(|v| !v.is_empty()).collect();
            print!("{}", shell::unset(*shell, &previous));
            return Ok(ExitCode::SUCCESS);
        }
        Command::Use { .. } | Command::Unuse if agent::active() => {
            return Err(omnifob_core::Coded::new(
                omnifob_core::Code::UseExec,
                "each command an agent runs starts in a new shell, so `fob use` cannot carry over; run commands as `fob exec <profile> -- <command>`",
            )
            .with("run", "fob exec <profile> -- <command>")
            .into());
        }
        Command::Use { .. } | Command::Unuse => {
            let shell = Shell::detect();
            bail!(
                "`fob use` and `fob unuse` change the current shell, which needs the shell integration. Add this to your shell's startup file:\n  {}",
                shell::activation_line(shell)
            );
        }
        _ => {}
    }
    // `fob config check` validates offline and formats errors as JSON when asked.
    if let Command::Config(ConfigCommand::Check { json }) = &command {
        let result: anyhow::Result<_> = (|| {
            let config_file = config_file()?;
            check_named_config(&config_file)?;
            let config = Config::load(&config_file)?;
            config.validate_offline().map_err(|e| {
                omnifob_core::Coded::wrap(
                    omnifob_core::Code::ConfigInvalid,
                    format!("validating {}", config_file.display()),
                    e,
                )
                .with("path", config_file.display().to_string())
            })?;
            Ok((config_file, config))
        })();
        return match result {
            Ok((config_file, config)) => {
                if *json {
                    let value = serde_json::json!({
                        "ok": true,
                        "path": config_file,
                        "integrations": config.integrations.len(),
                    });
                    println!("{}", serde_json::to_string_pretty(&value)?);
                } else {
                    let count = config.integrations.len();
                    let noun = if count == 1 {
                        "integration"
                    } else {
                        "integrations"
                    };
                    if stdout_interactive() {
                        let p = ui::Palette::detect_stdout();
                        println!(
                            "{}✓{} {}{}{} {}— {count} {noun}{}",
                            p.ok(),
                            p.reset(),
                            p.bold(),
                            config_file.display(),
                            p.reset(),
                            p.muted(),
                            p.reset(),
                        );
                    } else {
                        println!("ok   {} ({count} {noun})", config_file.display());
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(e) if *json => {
                let mut value = error_json(&e, hints);
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("ok".into(), false.into());
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
                Ok(ExitCode::FAILURE)
            }
            Err(e) => Err(e),
        };
    }
    let config_file = config_file()?;
    // `fob import --write` and `fob add` may create it.
    if !matches!(command, Command::Import(_) | Command::Add { .. }) {
        check_named_config(&config_file)?;
    }
    let config = Config::load(&config_file)?;
    *hints = LoginHints::from_config(&config);
    if config.agent.mark {
        omnifob_core::Context::current().set_agent_mark(true);
    }
    let stored = load_profiles(&command)?;
    let command_name = match &command {
        Command::Exec { .. } => "exec",
        Command::Creds { .. } => "creds",
        Command::Env { .. } => "env",
        Command::Console { .. } => "console",
        Command::Gh { .. } => "gh",
        Command::GitCredential { .. } => "git-credential",
        _ => "other",
    };
    let mut app = App {
        cache: omnifob_core::providers::active_profiles(&config, &stored),
        config,
        stored,
        command: command_name,
    };

    match command {
        Command::Login {
            integration,
            no_browser,
            device_code,
            token_stdin,
            from_clipboard,
            force,
            start,
            wait,
            json,
        } => {
            let integration = app.pick_integration(integration.as_deref(), "login")?;
            if start {
                app.login_start(&integration, no_browser, force, json)
                    .await?;
                return Ok(ExitCode::SUCCESS);
            }
            if wait {
                app.login_wait(&integration).await?;
                app.sync(std::slice::from_ref(&integration), false, false)
                    .await?;
                return Ok(ExitCode::SUCCESS);
            }
            app.login(
                &integration,
                no_browser,
                device_code,
                token_stdin,
                from_clipboard,
                force,
            )
            .await?;
            app.sync(std::slice::from_ref(&integration), false, false)
                .await?;
        }
        Command::Logout { all: true, .. } => app.logout_all().await?,
        Command::Logout { integration, .. } => {
            let integration = app.pick_integration(integration.as_deref(), "logout")?;
            app.logout(&integration).await?;
        }
        Command::Status { integration, json } => app.status(integration.as_deref(), json)?,
        Command::GitCredential { operation } => return app.git_credential(&operation).await,
        Command::Gh { args } => return app.gh(&args).await,
        Command::Shim { .. } => unreachable!("handled before loading the config"),
        Command::Check {
            profile,
            by,
            integration,
            quiet,
            json,
        } => {
            let output = if json {
                status::Output::Json
            } else if quiet {
                status::Output::Quiet
            } else {
                status::Output::Text
            };
            return app.check(&profile, &by, &integration, output).await;
        }
        Command::Add {
            kind,
            name,
            start_url,
            sso_region,
            login_region,
            region,
            mfa_serial,
            tenant,
            username,
            projects,
            sign_in,
            oauth_app,
            client_id,
            account_id,
            vars,
            login,
            print,
        } => {
            app.add(add::AddArgs {
                kind,
                name,
                start_url,
                sso_region,
                login_region,
                region,
                mfa_serial,
                tenant,
                username,
                projects,
                sign_in,
                oauth_app,
                client_id,
                account_id,
                vars,
                login,
                print,
            })
            .await?
        }
        Command::Rename { old, new } => app.rename(&old, &new).await?,
        Command::Remove { integration, yes } => {
            let integration = app.pick_integration(integration.as_deref(), "remove")?;
            app.remove(&integration, yes).await?;
        }
        Command::Sync {
            integrations,
            dry_run,
            json,
        } => app.sync(&integrations, dry_run, json).await?,
        Command::List {
            query: words,
            json,
            expand,
            account,
        } => {
            app.list(query(&words).as_deref(), json, expand, account.as_deref())
                .await?
        }
        Command::Env {
            profile,
            by,
            shell,
            unset,
            no_cache,
            ttl,
        } => {
            debug_assert!(!unset, "handled before loading the config");
            let previous = std::env::var("OMNIFOB_VARS").unwrap_or_default();
            let previous: Vec<&str> = previous.split(',').filter(|v| !v.is_empty()).collect();
            // `fob use` runs `fob env`, so both take the directory's default.
            let words = query(&profile);
            let pick = sync::Pick {
                directory_default: true,
                ..by.pick(&words)
            };
            let profile = app.select(pick).await?;
            if agent::active() {
                return Err(agent::refuse_to_print(&profile.id));
            }
            let creds = app.credentials(&profile, !no_cache, ttl).await?;
            let exports = shell::export(shell, &profile.id, &creds, &previous)?;
            let token_id = creds.token_id.as_deref();
            let handed = omnifob_core::audit::Event::Handed;
            app.audit(&profile, handed, "shell", creds.expires_at, token_id);
            print!("{exports}");
            eprintln!("fob: using {}{}", profile.id, expiry_note(&creds));
        }
        Command::Exec {
            profile,
            by,
            no_cache,
            ttl,
            revoke,
            server,
            no_server,
            token_file,
            scope_policy,
            command,
        } => {
            let words = query(&profile);
            let result = async {
                let scope_policy = scope_policy
                    .as_deref()
                    .map(|p| omnifob_core::config::load_aws_policy_file(p, "--scope-policy"))
                    .transpose()?;
                let options = exec::ExecOptions {
                    server,
                    no_server,
                    token_file,
                    scope_policy,
                };
                let pick = sync::Pick {
                    directory_default: true,
                    ..by.pick(&words)
                };
                let profile = app.select(pick).await?;
                // Before anything is fetched, so a wrong flag mints nothing.
                options.check(&profile)?;
                // Under an agent with `[agent] auto_revoke`, each command
                // gets a Cloudflare token of its own, deleted afterwards;
                // `--no-cache` does not opt out of it.
                let auto_revoke = agent::active()
                    && app.config.agent.auto_revoke
                    && matches!(profile.target, omnifob_core::Target::Cloudflare { .. });
                if revoke || auto_revoke {
                    return app.exec_and_revoke(&profile, ttl, &command).await;
                }
                // With `--server` too, so a sign-in it needs happens now and
                // the endpoint starts from these.
                let terms = app.terms(&profile, ttl, options.scope_policy.as_deref())?;
                let creds = app
                    .unaudited_credentials(&profile, !no_cache, &terms)
                    .await?;
                let (provision, via) = app.provision(&profile, &creds, terms, options).await?;
                // One audit entry, naming every way the command gets them;
                // `--server` hands AWS credentials over by the endpoint alone.
                let mut handed = Vec::new();
                if !server {
                    handed.push("env");
                }
                handed.extend(via.iter().copied());
                let handed = handed.join(", ");
                let audit = |event| {
                    let token_id = creds.token_id.as_deref();
                    app.audit(&profile, event, &handed, creds.expires_at, token_id);
                };
                if via.is_empty() {
                    return exec(&profile, &creds, &command, audit);
                }
                exec::run_to_end(&profile, &creds, &command, provision, audit).await
            }
            .await;
            // As `env` does: 125 when fob fails, so it is not mistaken for the
            // command's own status.
            return Ok(result.unwrap_or_else(|e| {
                if was_cancelled(&e) {
                    return ExitCode::from(CANCELLED);
                }
                report(&e, hints);
                ExitCode::from(exec::FOB_FAILED)
            }));
        }
        Command::Console {
            profile,
            by,
            print,
            copy,
            duration,
            service,
            region,
        } => {
            let options = providers::ConsoleOptions {
                duration,
                service,
                region,
            };
            let action = if print {
                console::Action::Print
            } else if copy {
                console::Action::Copy
            } else {
                console::Action::Open
            };
            let words = query(&profile);
            let pick = sync::Pick {
                directory_default: true,
                ..by.pick(&words)
            };
            app.console(pick, action, &options).await?
        }
        Command::Creds {
            profile,
            by,
            format,
            cluster,
            region,
            no_cache,
            ttl,
        } => {
            let words = query(&profile);
            let profile = app.select(by.pick(&words)).await?;
            // credential_process, fnox, Google's libraries and kubectl run
            // fob inside the agent's own commands and hand the output to a
            // program, not to the agent.
            if agent::active() && matches!(format, CredsFormat::Json) {
                return Err(agent::refuse_to_print(&profile.id));
            }
            // Options a format would ignore are refused, so a script that
            // passes them learns they did nothing.
            let eks = matches!(format, CredsFormat::K8sExec) && profile.target.is_aws();
            if (cluster.is_some() || region.is_some()) && !eks {
                bail!(
                    "--cluster and --region apply only to --format k8s-exec for AWS (EKS) profiles"
                );
            }
            let never_cached = matches!(format, CredsFormat::GcpExecutable)
                || (matches!(format, CredsFormat::K8sExec)
                    && matches!(profile.target, omnifob_core::Target::Azure { .. }));
            if no_cache && never_cached {
                bail!("--no-cache does not apply here: these tokens are fetched new every time");
            }
            if matches!(format, CredsFormat::GcpExecutable | CredsFormat::K8sExec) {
                if ttl.is_some() {
                    bail!("--ttl does not apply to --format gcp-executable or k8s-exec");
                }
                let output = app
                    .tool_creds(
                        &profile,
                        format,
                        cluster.as_deref(),
                        region.as_deref(),
                        !no_cache,
                    )
                    .await?;
                println!("{output}");
                return Ok(ExitCode::SUCCESS);
            }
            let via = match format {
                CredsFormat::Json => "json",
                CredsFormat::Fnox => "fnox",
                _ => "credential-process",
            };
            // Refused before anything is fetched where no credentials of the
            // profile's could fit; a command integration's are checked as
            // they come, since its program may print AWS variables.
            if matches!(format, CredsFormat::CredentialProcess)
                && !profile.target.is_aws()
                && !matches!(profile.target, omnifob_core::Target::Command { .. })
            {
                bail!("{} is not an AWS profile", profile.id);
            }
            let creds = app.credentials(&profile, !no_cache, ttl).await?;
            // Recorded once the output is ready: a failed conversion hands
            // nothing over.
            let output = creds_output(&profile, &creds, format)?;
            let token_id = creds.token_id.as_deref();
            let handed = omnifob_core::audit::Event::Handed;
            app.audit(&profile, handed, via, creds.expires_at, token_id);
            println!("{output}");
        }
        Command::Revoke { all: true, .. } => app.revoke_all().await?,
        Command::Revoke { profile, by, .. } => {
            let words = query(&profile);
            app.revoke(by.pick(&words)).await?
        }
        Command::Use { .. }
        | Command::Unuse
        | Command::Activate { .. }
        | Command::Vault(_)
        | Command::Config(_) => {
            unreachable!("handled before loading the config")
        }
        Command::Cloudflare(CloudflareCommand::AddTemplate {
            integration,
            name,
            permissions,
            optional,
            r2_buckets,
            zones,
            s3,
            ips,
            ttl,
            replace,
        }) => {
            let template = omnifob_core::config::CloudflareTemplate {
                permissions,
                optional,
                ttl,
                r2_buckets,
                s3,
                ips: (!ips.is_empty()).then_some(ips),
                zones,
            };
            app.add_template(&integration, &name, template, replace)
                .await?
        }
        Command::Cloudflare(command) => app.cloudflare(command).await?,
        Command::Import(ImportCommand::Aws { file, write }) => {
            import_aws(&app.config, file, write)?
        }
        Command::Discover(DiscoverCommand::Aws {
            integration,
            via,
            write,
            all,
            json,
            trust_only,
        }) => {
            // An unknown name fails before any other integration syncs.
            app.config.integration(&integration)?;
            app.ensure_synced().await?.report();
            let output = if json {
                DiscoverOutput::Json
            } else if write {
                DiscoverOutput::Write
            } else {
                DiscoverOutput::Print
            };
            discover_aws(&app, &integration, &via, all, trust_only, output).await?;
        }
        Command::Export(ExportCommand::AwsConfig {
            prefix,
            absolute,
            write,
            file,
        }) => {
            let skipped = app.ensure_synced().await?;
            skipped.report();
            export_aws_config(&app, &skipped, &prefix, absolute, write, file)?;
        }
        Command::Export(ExportCommand::GcpAdc {
            profile,
            by,
            audience,
            absolute,
            write,
        }) => {
            let words = query(&profile);
            let profile = app.select(by.pick(&words)).await?;
            export_gcp_adc(&app, &profile, &audience, absolute, write.as_deref())?;
        }
        Command::Renew { profile } => app.renew(&profile).await?,
    }
    Ok(ExitCode::SUCCESS)
}

/// Loads `profiles.json` for the commands that use it. Those that discover
/// profiles anyway (and rewrite the file), or only report on it, carry on
/// from no profiles when it cannot be read, so a corrupt file can be fixed
/// with `fob sync`. Commands that never look at profiles do not read it.
fn load_profiles(command: &Command) -> anyhow::Result<ProfileCache> {
    let tolerant = match command {
        Command::Import(_)
        | Command::GitCredential { .. }
        | Command::Cloudflare(CloudflareCommand::Permissions { .. })
        | Command::Cloudflare(CloudflareCommand::Templates { .. }) => {
            return Ok(ProfileCache::default());
        }
        Command::Check { profile, by, .. }
            if profile.is_empty() && by.account_id.is_none() && by.role.is_none() =>
        {
            return Ok(ProfileCache::default());
        }
        Command::Login { .. }
        | Command::Add { .. }
        | Command::Sync { .. }
        | Command::Status { .. }
        | Command::Logout { .. }
        | Command::Gh { .. }
        // Renaming or removing updates the cache; a damaged one is only
        // discovered profiles, which the next sync finds again.
        | Command::Rename { .. }
        | Command::Remove { .. }
        | Command::Revoke { all: true, .. } => true,
        _ => false,
    };
    match profiles_file().and_then(|file| ProfileCache::load(&file)) {
        Err(e) if tolerant => {
            tracing::warn!(run = "fob sync", "ignoring the discovered profiles: {e:#}");
            Ok(ProfileCache::default())
        }
        other => other,
    }
}

/// Joins profile words into one query; `None` when no words were given.
fn query(words: &[String]) -> Option<String> {
    (!words.is_empty()).then(|| words.join(" "))
}

/// Remembers that a profile was used, for the picker's ordering.
pub(crate) fn record_use(profile_id: &str) {
    let recorded =
        history::file().and_then(|path| History::record(&path, profile_id, Timestamp::now()));
    if let Err(e) = recorded {
        tracing::debug!("could not save the usage history: {e:#}");
    }
}

fn profiles_file() -> anyhow::Result<std::path::PathBuf> {
    Ok(paths::state_dir()?.join("profiles.json"))
}

impl App {
    /// Goes on with the profiles `profiles.json` now has.
    pub(crate) fn reload(&mut self, stored: ProfileCache) {
        self.cache = omnifob_core::providers::active_profiles(&self.config, &stored);
        self.stored = stored;
    }

    /// Runs `f`, signing in first and retrying once if the integration needs it.
    pub(crate) async fn with_login<T, F, Fut>(&self, f: F) -> anyhow::Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = omnifob_core::Result<T>>,
    {
        match f().await {
            Err(Error::NeedsLogin {
                integration,
                reason,
            }) if interactive() => {
                self.sign_in_again(&integration, &reason).await?;
                Ok(f().await?)
            }
            other => Ok(other?),
        }
    }

    /// Signs in to `integration` again, since `reason` found its sign-in
    /// lacking (which is why it is not kept).
    pub(crate) async fn sign_in_again(
        &self,
        integration: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        eprintln!("fob: {reason}; signing in again");
        self.login(integration, false, false, false, false, true)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_hints_classify_from_loaded_config_without_reloading() {
        let config = Config::parse(
            r#"
[integrations.sso]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.tok]
type = "token"
preset = "hetzner"

[integrations.gh_default]
type = "github"
username = "octocat"

[integrations.gh_own_unregistered]
type = "github"
username = "octocat"
oauth_app = "own"

[integrations.gh_own_registered]
type = "github"
username = "octocat"
oauth_app = "own"
client_id = "app-1"
"#,
        )
        .unwrap();
        let hints = LoginHints::from_config(&config);

        for name in ["sso", "gh_default", "gh_own_registered"] {
            let err: anyhow::Error = Error::needs_login(name, "not signed in").into();
            let (code, details) = classify(&err, &hints);
            assert_eq!(code, omnifob_core::Code::LoginRequired);
            assert_eq!(
                details.get("two_step"),
                Some(&serde_json::json!(true)),
                "{name}"
            );
            assert_eq!(
                details.get("start"),
                Some(&serde_json::json!(format!(
                    "fob login {name} --start --json"
                )))
            );
            assert_eq!(
                details.get("wait"),
                Some(&serde_json::json!(format!("fob login {name} --wait")))
            );
            assert_eq!(
                details.get("run"),
                Some(&serde_json::json!(format!("fob login {name}")))
            );
        }

        for name in ["tok", "gh_own_unregistered"] {
            let err: anyhow::Error = Error::needs_login(name, "not signed in").into();
            let (code, details) = classify(&err, &hints);
            assert_eq!(code, omnifob_core::Code::LoginRequired);
            assert_eq!(
                details.get("two_step"),
                Some(&serde_json::json!(false)),
                "{name}"
            );
            assert!(!details.contains_key("start"), "{name}: {details:?}");
            assert!(!details.contains_key("wait"), "{name}: {details:?}");
            assert_eq!(
                details.get("run"),
                Some(&serde_json::json!(format!("fob login {name}")))
            );
        }

        // Before config load (empty hints), LoginRequired omits two_step/start/wait.
        let err: anyhow::Error = Error::needs_login("sso", "not signed in").into();
        let (code, details) = classify(&err, &LoginHints::default());
        assert_eq!(code, omnifob_core::Code::LoginRequired);
        assert!(!details.contains_key("two_step"));
        assert!(!details.contains_key("start"));
        assert!(!details.contains_key("wait"));
        assert_eq!(
            details.get("run"),
            Some(&serde_json::json!("fob login sso"))
        );
    }
}
