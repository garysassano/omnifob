//! `fob status` and `fob check`: what is configured and whether it works.

use std::process::ExitCode;

use anyhow::bail;
use jiff::Timestamp;
use omnifob_core::providers::{self, SignIn, SignedOutReason, Standing};
use omnifob_core::{Integration, paths};
use serde_json::json;

use crate::App;
use crate::login::{provider_name, provider_tint};
use crate::picker::{Tint, Tone};
use crate::ui::{Palette, pad, terminal_cols, width};

/// How `fob check` reports.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    Text,
    Quiet,
    Json,
}

impl App {
    /// Checks every integration's sign-in (or those named), several profiles
    /// named in full, or the one profile named by `profile_words` / `by`.
    pub(crate) async fn check(
        &mut self,
        profile_words: &[String],
        by: &crate::cli::ByAccount,
        integrations: &[String],
        output: Output,
    ) -> anyhow::Result<ExitCode> {
        let hints = crate::LoginHints::from_config(&self.config);
        let words = crate::query(profile_words);
        let pick = by.pick(&words);
        // (what, is it a profile, the result)
        let mut results: Vec<(String, bool, Result<String, Failure>)> = Vec::new();
        if pick.names_profile() {
            // Fast path: when every positional word is already an exact active
            // profile id, skip discovery so an unrelated missing integration
            // makes zero requests. Otherwise obtain one active view before
            // classifying whether multiple words are full ids or one search.
            let all_exact = |cache: &omnifob_core::profile::ProfileCache| {
                !profile_words.is_empty()
                    && !pick.by_account()
                    && profile_words
                        .iter()
                        .all(|w| cache.all().any(|p| p.id == *w))
            };
            let skipped = if all_exact(&self.cache) {
                crate::sync::Skipped::default()
            } else {
                self.ensure_synced().await?
            };
            let profiles = if profile_words.len() > 1 && all_exact(&self.cache) {
                profile_words
                    .iter()
                    .map(|id| self.select_prepared(Some(id.as_str()), &skipped))
                    .collect::<anyhow::Result<Vec<_>>>()?
            } else {
                vec![self.select_prepared(pick, &skipped)?]
            };
            // All at once, reported in the order given.
            let check_all = futures_util::future::join_all(
                profiles
                    .iter()
                    .map(|profile| providers::check_profile(&self.config, profile)),
            );
            let outcomes = if output == Output::Text {
                let label = match profiles.as_slice() {
                    [only] => format!("Checking '{}'...", only.id),
                    many => format!("Checking {} profiles...", many.len()),
                };
                crate::login_ui::with_spinner(&label, check_all).await
            } else {
                check_all.await
            };
            for (profile, result) in profiles.iter().zip(outcomes) {
                results.push((
                    profile.id.clone(),
                    true,
                    result.map_err(|e| Failure::from_error(e, &hints)),
                ));
            }
        } else {
            if self.config.integrations.is_empty() {
                bail!(
                    "no integrations configured in {}",
                    paths::config_file()?.display()
                );
            }
            let names: Vec<&str> = if integrations.is_empty() {
                self.config
                    .integrations
                    .keys()
                    .map(String::as_str)
                    .collect()
            } else {
                integrations.iter().map(String::as_str).collect()
            };
            let checked = names
                .iter()
                .map(|name| Ok((*name, self.config.integration(name)?)))
                .collect::<anyhow::Result<Vec<_>>>()?;
            // All at once, reported in the order given (config order).
            let check_all = futures_util::future::join_all(
                checked
                    .iter()
                    .map(|(name, integration)| providers::check_sign_in(name, integration)),
            );
            let outcomes = if output == Output::Text {
                let label = match checked.as_slice() {
                    [(only, _)] => format!("Checking '{only}'..."),
                    many => format!("Checking {} integrations...", many.len()),
                };
                crate::login_ui::with_spinner(&label, check_all).await
            } else {
                check_all.await
            };
            for ((name, _), result) in checked.iter().zip(outcomes) {
                results.push((
                    name.to_string(),
                    false,
                    result.map_err(|e| Failure::from_error(e, &hints)),
                ));
            }
        }
        let exit = check_exit_code(results.iter().filter_map(|(_, _, r)| r.as_ref().err()));
        match output {
            Output::Quiet => {}
            Output::Text => {
                if crate::stdout_interactive() {
                    let p = crate::ui::Palette::detect_stdout();
                    for (what, _, result) in &results {
                        match result {
                            Ok(detail) => println!(
                                "{}✓{} {}{what}{} {}— {detail}{}",
                                p.ok(),
                                p.reset(),
                                p.bold(),
                                p.reset(),
                                p.muted(),
                                p.reset(),
                            ),
                            Err(failure) => println!(
                                "{}✗{} {}{what}{} {}— {}{}",
                                p.warn(),
                                p.reset(),
                                p.bold(),
                                p.reset(),
                                p.muted(),
                                failure.message,
                                p.reset(),
                            ),
                        }
                    }
                } else {
                    for (what, _, result) in &results {
                        match result {
                            Ok(detail) => println!("ok   {what}: {detail}"),
                            Err(failure) => println!("FAIL {what}: {}", failure.message),
                        }
                    }
                }
            }
            Output::Json => {
                let rows: Vec<serde_json::Value> = results
                    .iter()
                    .map(|(what, is_profile, result)| check_row(what, *is_profile, result))
                    .collect();
                let value = json!({
                    "results": rows,
                    "warnings": crate::logging::warnings_json(),
                });
                println!("{}", serde_json::to_string_pretty(&value)?);
            }
        }
        Ok(exit)
    }

    /// What is configured and whether each sign-in is stored (offline; use
    /// `fob check` to ask the providers).
    pub(crate) fn status(&self, only: Option<&str>, json: bool) -> anyhow::Result<()> {
        if let Some(name) = only {
            self.config.integration(name)?;
        }
        let now = Timestamp::now();
        let active = active_profile();
        let secrets = omnifob_core::store::description()?;
        let mut rows = Vec::new();
        let mut unreadable = Vec::new();
        for (name, integration) in &self.config.integrations {
            if only.is_some_and(|selected| selected != name) {
                continue;
            }
            let synced = self.cache.integrations.get(name);
            let (sign_in, account, state) = match providers::snapshot(name, integration) {
                Ok(providers::Snapshot { sign_in, account }) => {
                    let state = describe(
                        name,
                        integration,
                        sign_in,
                        account.as_deref(),
                        synced.is_some(),
                        now,
                    );
                    (Some(sign_in), account, state)
                }
                // One that cannot be read hides none of the others. What has
                // a code, such as a locked vault, is no matter of one entry.
                Err(e)
                    if only.is_none()
                        && omnifob_core::classify(&e).0 == omnifob_core::Code::Other =>
                {
                    let state = format!("cannot be read: {e:#}");
                    unreadable.push((name.as_str(), e));
                    (None, None, state)
                }
                Err(e) => return Err(e),
            };
            let provider = status_provider_label(integration, account.as_deref());
            rows.push(Row {
                name,
                kind: integration.kind(),
                provider,
                tint: provider_tint(integration),
                state,
                sign_in,
                account,
                profiles: synced.map_or(0, |s| s.profiles.len()),
                synced_at: synced.map(|s| s.synced_at),
            });
        }
        if !rows.is_empty() && unreadable.len() == rows.len() {
            return Err(unreadable.swap_remove(0).1);
        }
        let result = if unreadable.is_empty() {
            Ok(())
        } else {
            let names: Vec<&str> = unreadable.iter().map(|(name, _)| *name).collect();
            Err(anyhow::anyhow!(
                "could not read the sign-in of {}",
                names.join(", ")
            ))
        };
        let skills = crate::skill::installed();
        if json {
            let integrations: Vec<serde_json::Value> = rows
                .iter()
                .map(|row| {
                    let standing = row.standing(now);
                    // Unknown (`null`) when it cannot be read.
                    let signed_in = standing.map(|s| s != Standing::SignedOut);
                    let needs_check = standing == Some(Standing::NeedsCheck);
                    // `reason` is shown only when signed out.
                    let (expires_at, renews, reason) = match row.sign_in {
                        None => (None, false, None),
                        Some(SignIn::SignedOut(reason)) => (
                            None,
                            false,
                            Some(signed_out_reason(reason, row.synced_at.is_some()).0),
                        ),
                        Some(SignIn::Token) => (None, false, None),
                        Some(SignIn::Session {
                            expires_at,
                            refreshable,
                        }) => (Some(expires_at), refreshable, Some("session_expired")),
                    };
                    let mut obj = serde_json::Map::new();
                    obj.insert("name".into(), json!(row.name));
                    obj.insert("type".into(), json!(row.kind));
                    obj.insert("signed_in".into(), json!(signed_in));
                    obj.insert("needs_check".into(), json!(needs_check));
                    if signed_in == Some(false)
                        && let Some(reason) = reason
                    {
                        obj.insert("reason".into(), json!(reason));
                        obj.insert("run".into(), json!(format!("fob login {}", row.name)));
                    }
                    obj.insert("expires_at".into(), json!(expires_at));
                    obj.insert("renews".into(), json!(renews));
                    obj.insert("account".into(), json!(row.account));
                    obj.insert("state".into(), json!(row.state));
                    obj.insert("profiles".into(), json!(row.profiles));
                    obj.insert("synced_at".into(), json!(row.synced_at));
                    serde_json::Value::Object(obj)
                })
                .collect();
            let skills: Vec<serde_json::Value> = skills
                .iter()
                .map(|copy| {
                    json!({
                        // Lossy, as JSON holds only Unicode.
                        "path": copy.path.to_string_lossy(),
                        "fob_version": copy.version,
                        "current": copy.is_current(),
                    })
                })
                .collect();
            let value = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config": paths::config_file()?,
                "secrets": secrets,
                "active_profile": active.as_ref().map(|a| &a.0),
                "active_expires_at": active.as_ref().and_then(|a| a.1),
                "integrations": integrations,
                "skills": skills,
                "warnings": crate::logging::warnings_json(),
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            return result;
        }
        if crate::stdout_interactive() {
            print_status_interactive(&secrets, active.as_ref(), &skills, &rows, now)?;
            return result;
        }
        println!("Secrets: {secrets}");
        if let Some((id, expires_at)) = &active {
            let until = match expires_at {
                Some(at) if *at <= now => " (expired)".to_string(),
                Some(at) => format!(" (expires in {})", age(at.duration_since(now))),
                None => String::new(),
            };
            println!("Active in this shell: {id}{until}");
        }
        for problem in skills.iter().filter_map(crate::skill::Copy::problem) {
            println!("Note: {problem}");
        }
        if rows.is_empty() {
            println!(
                "No integrations configured in {}",
                paths::config_file()?.display()
            );
        }
        let name_width = rows
            .iter()
            .map(|r| crate::ui::width(r.name))
            .max()
            .unwrap_or(0);
        let kind_width = rows.iter().map(|r| r.kind.len()).max().unwrap_or(0);
        for row in &rows {
            let synced = match row.synced_at {
                Some(at) => format!("synced {} ago", age(now.duration_since(at))),
                None => "not synced".to_string(),
            };
            println!(
                "{}  {}  {}, {}, {synced}",
                crate::ui::pad(row.name, name_width),
                crate::ui::pad(row.kind, kind_width),
                row.state,
                crate::profiles_count(row.profiles)
            );
        }
        if rows
            .iter()
            .any(|row| row.standing(now) == Some(Standing::NeedsCheck))
        {
            println!(
                "Sign-ins that renew \"if still open\" may have ended since; `fob check` asks the providers."
            );
        }
        result
    }
}

/// Exit status for `fob check`: 0 when every check passed, 3
/// (`EXIT_LOGIN_REQUIRED`) when every failure needs `fob login`, and 1
/// otherwise.
fn check_exit_code<'a>(failures: impl Iterator<Item = &'a Failure>) -> ExitCode {
    let mut any = false;
    let mut all_login = true;
    for failure in failures {
        any = true;
        if failure.code != omnifob_core::Code::LoginRequired {
            all_login = false;
        }
    }
    if !any {
        ExitCode::SUCCESS
    } else if all_login {
        ExitCode::from(crate::EXIT_LOGIN_REQUIRED)
    } else {
        ExitCode::FAILURE
    }
}

/// A failed check: its message, and its code for programs.
#[derive(Clone)]
struct Failure {
    message: String,
    code: omnifob_core::Code,
    details: serde_json::Map<String, serde_json::Value>,
}

impl Failure {
    fn from_error(e: omnifob_core::Error, hints: &crate::LoginHints) -> Self {
        let e = anyhow::Error::from(e);
        let (code, details) = crate::classify(&e, hints);
        Self {
            message: format!("{e:#}"),
            code,
            details,
        }
    }
}

/// A row of `fob check --json`: what was checked, by its `profile` or
/// `integration` key, which no value of a failure replaces. A failed
/// profile's row may carry `integration` too: the integration it uses.
fn check_row(what: &str, is_profile: bool, result: &Result<String, Failure>) -> serde_json::Value {
    let mut row = check_json(result);
    row[if is_profile { "profile" } else { "integration" }] = what.into();
    row
}

/// A check's result as JSON: `ok`, `detail`, and a failure's `code`.
fn check_json(result: &Result<String, Failure>) -> serde_json::Value {
    match result {
        Ok(detail) => json!({ "ok": true, "detail": detail }),
        Err(failure) => {
            // The code's values too (`run`, `integration`), as `fob-error`
            // gives them; the fixed keys win over a value of the same name.
            let mut object = failure.details.clone();
            object.insert("ok".into(), false.into());
            object.insert("detail".into(), failure.message.clone().into());
            object.insert("code".into(), failure.code.as_str().into());
            object.into()
        }
    }
}

struct Row<'a> {
    name: &'a str,
    kind: &'static str,
    provider: String,
    tint: Option<Tint>,
    state: String,
    /// `None` when it cannot be read; `state` says why.
    sign_in: Option<SignIn>,
    account: Option<String>,
    profiles: usize,
    synced_at: Option<Timestamp>,
}

impl Row<'_> {
    fn standing(&self, now: Timestamp) -> Option<Standing> {
        self.sign_in.map(|s| s.standing(now))
    }
}

/// Terminal provider label for `fob status`. Drops the configured GitHub
/// username only when the observed signed-in account matches it so the
/// username is not shown twice in the same entry.
fn status_provider_label(integration: &Integration, observed_account: Option<&str>) -> String {
    if let Integration::GitHub(config) = integration
        && observed_account.is_some_and(|obs| obs.eq_ignore_ascii_case(&config.username))
    {
        return "GitHub".to_string();
    }
    provider_name(integration)
}

fn print_status_interactive(
    secrets: &str,
    active: Option<&(String, Option<Timestamp>)>,
    skills: &[crate::skill::Copy],
    rows: &[Row<'_>],
    now: Timestamp,
) -> anyhow::Result<()> {
    let config_path = paths::config_file()?;
    let problems: Vec<String> = skills
        .iter()
        .filter_map(crate::skill::Copy::problem)
        .collect();
    let rendered = format_status_interactive(
        secrets,
        active,
        &problems,
        rows,
        now,
        &config_path,
        Palette::detect_stdout(),
        terminal_cols(),
    );
    print!("{rendered}");
    Ok(())
}

/// Word-wraps `text` so each line fits within `max_cols` display cells when
/// possible; an individual word wider than `max_cols` stays intact on its own
/// line rather than splitting mid-token.
fn wrap_words(text: &str, max_cols: usize) -> Vec<String> {
    if max_cols == 0 || width(text) <= max_cols {
        return vec![text.to_string()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if width(&current) + 1 + width(word) <= max_cols {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn format_status_interactive(
    secrets: &str,
    active: Option<&(String, Option<Timestamp>)>,
    problems: &[String],
    rows: &[Row<'_>],
    now: Timestamp,
    config_path: &std::path::Path,
    p: Palette,
    cols: usize,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "{}Secrets{}  {secrets}", p.muted(), p.reset());
    if let Some((id, expires_at)) = active {
        let until = match expires_at {
            Some(at) if *at <= now => " (expired)".to_string(),
            Some(at) => format!(" (expires in {})", age(at.duration_since(now))),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "{}Active{}   {}{id}{}{}{until}{}",
            p.muted(),
            p.reset(),
            p.bold(),
            p.reset(),
            p.muted(),
            p.reset(),
        );
    }
    for problem in problems {
        let _ = writeln!(
            out,
            "{}·{} {}{problem}{}",
            p.warn(),
            p.reset(),
            p.muted(),
            p.reset()
        );
    }
    if rows.is_empty() {
        let _ = writeln!(
            out,
            "\n{}· No integrations configured in {}{}",
            p.muted(),
            config_path.display(),
            p.reset(),
        );
        return out;
    }
    out.push('\n');

    let name_width = rows.iter().map(|r| width(r.name)).max().unwrap_or(0);
    let provider_width = rows.iter().map(|r| width(&r.provider)).max().unwrap_or(0);
    let state_width = rows.iter().map(|r| width(&r.state)).max().unwrap_or(0);
    let profiles_labels: Vec<String> = rows
        .iter()
        .map(|r| crate::profiles_count(r.profiles))
        .collect();
    let profiles_width = profiles_labels.iter().map(|s| width(s)).max().unwrap_or(0);
    let synced_labels: Vec<String> = rows
        .iter()
        .map(|r| match r.synced_at {
            Some(at) => format!("synced {} ago", age(now.duration_since(at))),
            None => "not synced".to_string(),
        })
        .collect();
    let meta_labels: Vec<String> = profiles_labels
        .iter()
        .zip(&synced_labels)
        .map(|(profiles, synced)| format!("{} · {synced}", pad(profiles, profiles_width)))
        .collect();
    let meta_width = meta_labels.iter().map(|s| width(s)).max().unwrap_or(0);

    // One aligned row per integration when the whole table fits; otherwise
    // move diagnostic state onto indented continuation lines for every row.
    let single_line_fits =
        2 + name_width + 2 + provider_width + 2 + state_width + 2 + meta_width <= cols;
    let heading_with_meta_fits = 2 + name_width + 2 + provider_width + 2 + meta_width <= cols;
    let wrap_limit = cols.saturating_sub(4).max(16);

    for (row, meta) in rows.iter().zip(&meta_labels) {
        let tone = match row.standing(now) {
            Some(Standing::SignedIn) => Tone::Good,
            Some(Standing::NeedsCheck) | None => Tone::Warn,
            Some(Standing::SignedOut) => Tone::Off,
        };
        let (dot, dot_color) = p.dot(tone);
        let signed_out = tone == Tone::Off;
        let name = pad(row.name, name_width);
        let provider = pad(&row.provider, provider_width);
        let name_color = if signed_out { p.muted() } else { p.bold() };
        let provider_color = p.tint(row.tint);
        let state_color = if signed_out { p.muted() } else { "" };
        let state_reset = if signed_out { p.reset() } else { "" };

        if single_line_fits {
            let state = pad(&row.state, state_width);
            let _ = writeln!(
                out,
                "{dot_color}{dot}{} {name_color}{name}{}  {provider_color}{provider}{}  {state_color}{state}{state_reset}  {}{meta}{}",
                p.reset(),
                p.reset(),
                p.reset(),
                p.muted(),
                p.reset(),
            );
        } else if heading_with_meta_fits {
            let _ = writeln!(
                out,
                "{dot_color}{dot}{} {name_color}{name}{}  {provider_color}{provider}{}  {}{meta}{}",
                p.reset(),
                p.reset(),
                p.reset(),
                p.muted(),
                p.reset(),
            );
            for line in wrap_words(&row.state, wrap_limit) {
                let _ = writeln!(out, "    {state_color}{line}{state_reset}");
            }
        } else {
            let _ = writeln!(
                out,
                "{dot_color}{dot}{} {name_color}{name}{}  {provider_color}{}{}",
                p.reset(),
                p.reset(),
                row.provider,
                p.reset(),
            );
            let _ = writeln!(out, "    {}{}{}", p.muted(), meta.trim(), p.reset());
            for line in wrap_words(&row.state, wrap_limit) {
                let _ = writeln!(out, "    {state_color}{line}{state_reset}");
            }
        }
    }
    if rows
        .iter()
        .any(|row| row.standing(now) == Some(Standing::NeedsCheck))
    {
        let _ = writeln!(
            out,
            "\n{}· Run `fob check` to see whether these sessions can still renew.{}",
            p.muted(),
            p.reset(),
        );
    }
    out
}

/// The profile `fob use` made active in this shell, and when its
/// credentials expire.
fn active_profile() -> Option<(String, Option<Timestamp>)> {
    let id = std::env::var("OMNIFOB_PROFILE")
        .ok()
        .filter(|v| !v.is_empty())?;
    let expires_at = std::env::var("OMNIFOB_EXPIRES_AT")
        .ok()
        .and_then(|v| v.parse().ok());
    Some((id, expires_at))
}

/// Why an integration is signed out: the stable code `fob status --json`
/// gives as `reason`, and the words the table adds, if any. An integration
/// that has synced was signed in once, so its sign-in ended (it expired and
/// was cleared, or `fob logout` removed it) rather than never existing.
fn signed_out_reason(
    reason: SignedOutReason,
    synced: bool,
) -> (&'static str, Option<&'static str>) {
    match reason {
        SignedOutReason::NotSignedIn if synced => ("signed_out", None),
        SignedOutReason::NotSignedIn => ("never_signed_in", Some("never signed in")),
        // fob dropped it when the provider would not renew it: the same
        // code as a stored session that expired.
        SignedOutReason::Ended => ("session_expired", Some("session ended")),
        SignedOutReason::OlderRelease => ("older_release", Some("stored by an older release")),
    }
}

/// A sign-in's state in words.
fn describe(
    name: &str,
    integration: &Integration,
    sign_in: SignIn,
    account: Option<&str>,
    synced: bool,
    now: Timestamp,
) -> String {
    match sign_in {
        // When fob found it, not when it ended: the next use after the end.
        SignIn::SignedOut(SignedOutReason::Ended) => match providers::ended::get(name) {
            Some(ended) => format!(
                "signed out (session ended, found {} ago; run `fob login {name}`)",
                age(now.duration_since(ended.detected_at))
            ),
            None => format!("signed out (session ended; run `fob login {name}`)"),
        },
        SignIn::SignedOut(reason) => match signed_out_reason(reason, synced).1 {
            Some(why) => format!("signed out ({why}; run `fob login {name}`)"),
            None => format!("signed out (run `fob login {name}`)"),
        },
        SignIn::Token => match integration {
            Integration::Cloudflare(_) => "signed in (bootstrap token)".to_string(),
            Integration::AwsIam(_) => "signed in (access key)".to_string(),
            Integration::Command(_) => "runs a program; nothing stored".to_string(),
            Integration::GitHub(_) => match account {
                Some(login) => format!("signed in as {login} (stored token)"),
                None => "signed in (stored token)".to_string(),
            },
            Integration::Gcp(_) | Integration::Azure(_) => match account {
                Some(email) => format!("signed in as {email}, renews automatically"),
                None => "signed in".to_string(),
            },
            _ => "signed in (stored token)".to_string(),
        },
        SignIn::Session {
            expires_at,
            refreshable,
        } if expires_at > now => {
            let renew = if refreshable {
                ", renews automatically"
            } else {
                ""
            };
            format!(
                "signed in until {}{renew}",
                expires_at.strftime("%Y-%m-%d %H:%M UTC")
            )
        }
        SignIn::Session {
            expires_at,
            refreshable: true,
        } => {
            let session = match integration {
                Integration::AwsSso(_) => "the portal session",
                Integration::AwsLogin(_) => "the console sign-in",
                Integration::Cloudflare(_) => "the browser sign-in",
                _ => "the sign-in",
            };
            // Saying "signed in" here misled: the portal session usually
            // ends after 8 hours, and only the provider knows whether it has.
            format!(
                "token expired {} ago; renews on next use if {session} is still open",
                age(now.duration_since(expires_at))
            )
        }
        SignIn::Session { .. } => format!("session expired (run `fob login {name}`)"),
    }
}

/// A duration in its largest whole unit: "40s", "5m", "3h", "2d".
fn age(d: jiff::SignedDuration) -> String {
    let secs = d.as_secs().max(0);
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_check_keeps_its_fixed_keys() {
        let mut details = serde_json::Map::new();
        for key in ["ok", "detail", "code", "profile", "integration", "run"] {
            details.insert(key.into(), "clash".into());
        }
        let failure = Err(Failure {
            message: "ended".into(),
            code: omnifob_core::Code::LoginRequired,
            details,
        });
        let row = check_row("a/b/c", true, &failure);
        assert_eq!(row["ok"], false);
        assert_eq!(row["detail"], "ended");
        assert_eq!(row["code"], "login_required");
        assert_eq!(row["profile"], "a/b/c");
        assert_eq!(row["run"], "clash");
        assert_eq!(check_row("a", false, &failure)["integration"], "a");
        assert_eq!(check_row("a", false, &Ok("fine".into()))["ok"], true);
    }

    #[test]
    fn ages_use_their_largest_unit() {
        let s = jiff::SignedDuration::from_secs;
        assert_eq!(age(s(-5)), "0s");
        assert_eq!(age(s(59)), "59s");
        assert_eq!(age(s(61)), "1m");
        assert_eq!(age(s(3 * 3600 + 5)), "3h");
        assert_eq!(age(s(2 * 86400 + 7)), "2d");
    }

    #[test]
    fn status_provider_label_deduplicates_matching_github_username_only() {
        let config = omnifob_core::Config::parse(
            "[integrations.gh]\ntype = \"github\"\nusername = \"octocat\"\n",
        )
        .unwrap();
        let gh = &config.integrations["gh"];
        assert_eq!(status_provider_label(gh, Some("octocat")), "GitHub");
        assert_eq!(status_provider_label(gh, Some("OctoCat")), "GitHub");
        assert_eq!(status_provider_label(gh, Some("other")), "GitHub · octocat");
        assert_eq!(status_provider_label(gh, None), "GitHub · octocat");
    }

    #[test]
    fn format_status_interactive_adapts_to_width_and_uses_warning_marker() {
        let now: Timestamp = "2026-12-21T12:00:00Z".parse().unwrap();
        let plain = Palette {
            styled: false,
            truecolor: false,
        };
        let rows = vec![
            Row {
                name: "cf",
                kind: "cloudflare",
                provider: "Cloudflare".into(),
                tint: None,
                state: "signed out (run `fob login cf`)".into(),
                sign_in: Some(SignIn::SignedOut(SignedOutReason::NotSignedIn)),
                account: None,
                profiles: 20,
                synced_at: Some(now - jiff::SignedDuration::from_hours(48)),
            },
            Row {
                name: "work",
                kind: "aws-sso",
                provider: "AWS IAM Identity Center".into(),
                tint: None,
                state:
                    "token expired 2h ago; renews on next use if the portal session is still open"
                        .into(),
                sign_in: Some(SignIn::Session {
                    expires_at: now - jiff::SignedDuration::from_hours(2),
                    refreshable: true,
                }),
                account: None,
                profiles: 3,
                synced_at: Some(now - jiff::SignedDuration::from_hours(4)),
            },
        ];
        let path = std::path::Path::new("/tmp/config.toml");

        // 80 columns: moves long diagnostics onto indented continuation lines and shows `!` warning.
        let at_80 = format_status_interactive("keyutils", None, &[], &rows, now, path, plain, 80);
        assert!(at_80.contains("○ cf"), "{at_80}");
        assert!(at_80.contains("! work  AWS IAM Identity Center"), "{at_80}");
        assert!(at_80.contains("\n    token expired 2h ago;"), "{at_80}");
        assert!(at_80.contains("· Run `fob check`"), "{at_80}");
        for line in at_80.lines() {
            assert!(width(line) <= 80, "overflow at 80: {line:?}");
        }

        // 40 columns: splits metadata onto its own continuation line too.
        let at_40 = format_status_interactive("keyutils", None, &[], &rows, now, path, plain, 40);
        assert!(
            at_40.contains("\n    20 profiles · synced 2d ago\n"),
            "{at_40}"
        );
        assert!(at_40.contains("\n    signed out"), "{at_40}");

        // 160 columns: fits every integration onto one aligned line.
        let at_160 = format_status_interactive("keyutils", None, &[], &rows, now, path, plain, 160);
        assert!(
            at_160.lines().any(|l| l.starts_with("! work")
                && l.contains("token expired 2h ago")
                && l.contains("3 profiles")),
            "{at_160}"
        );
    }
}
