//! `fob sync` and `fob list`, and picking a profile for the commands that use
//! one (`fob exec`, `fob use` and the rest).

use std::collections::{BTreeMap, HashMap};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, bail};
use jiff::Timestamp;
use omnifob_core::history::{self, History};
use omnifob_core::labels::{self, Access};
use omnifob_core::profile::{ProfileCache, SyncedProfiles};
use omnifob_core::{Code, Coded, Error, Integration, Profile, Target, paths, providers};

use crate::login::{provider_name, provider_tint};
use crate::picker::{Choice, Picker, Sort, Tone};
use crate::{App, agent, interactive, profiles_file, ui};

/// How often a sync discovers an integration that other commands sync at the
/// same time before it gives up.
const PUBLISH_ATTEMPTS: usize = 3;

/// The config file in use, spelled one way however it was named.
fn active_config_file() -> anyhow::Result<PathBuf> {
    let file = paths::config_file()?;
    // What a link leads to may have a name that JSON cannot hold.
    let target = file.canonicalize().ok().filter(|f| f.to_str().is_some());
    Ok(target.unwrap_or(file))
}

/// An integration that did not sync, and why.
struct Failure {
    integration: String,
    /// Whether its profiles were found but could not be saved.
    found: bool,
    error: anyhow::Error,
}

impl Failure {
    fn to_json(&self, hints: &crate::LoginHints) -> serde_json::Value {
        let mut row = crate::error_json(&self.error, hints);
        row["integration"] = self.integration.as_str().into();
        row["stage"] = if self.found { "save" } else { "discover" }.into();
        row
    }
}

/// What a sync did.
#[derive(Default)]
struct Report {
    /// The integrations whose profiles were saved, and how many each has.
    synced: Vec<(String, usize)>,
    /// The integrations dropped, as the config no longer has them.
    dropped: Vec<String>,
    failures: Vec<Failure>,
    /// Why the last write of the profiles failed. The integrations it would
    /// have saved are among the failures.
    unsaved: Option<anyhow::Error>,
}

impl Report {
    fn fails(&mut self, integration: &str, error: impl Into<anyhow::Error>) {
        self.failures.push(Failure {
            integration: integration.to_string(),
            found: false,
            error: error.into(),
        });
    }

    fn to_json(&self, hints: &crate::LoginHints) -> serde_json::Value {
        let synced = self.synced.iter();
        let synced =
            synced.map(|(name, count)| serde_json::json!({ "name": name, "profiles": count }));
        let mut report = serde_json::json!({
            "integrations": synced.collect::<Vec<_>>(),
            "dropped": self.dropped,
            "failures": self.failures.iter().map(|f| f.to_json(hints)).collect::<Vec<_>>(),
            "warnings": crate::logging::warnings_json(),
        });
        // Also when there is no integration it would have saved.
        if let Some(unsaved) = &self.unsaved {
            report["unsaved"] = crate::error_json(unsaved, hints);
        }
        report
    }

    /// The command's result. Every failure but the one returned is printed,
    /// last, so none of them scrolls away.
    fn result(mut self, hints: &crate::LoginHints) -> anyhow::Result<()> {
        let total = self.synced.len() + self.failures.len();
        if let Some(unsaved) = self.unsaved {
            // Said once, not for each integration.
            print_failures(self.failures.iter().filter(|f| !f.found));
            return Err(unsaved.context("saving the synced profiles"));
        }
        // The person left a sign-in, which ends the command as `Ctrl+C` does.
        if let Some(left) = self
            .failures
            .iter()
            .position(|f| f.error.is::<ui::Cancelled>())
        {
            let left = self.failures.remove(left);
            print_failures(self.failures.iter());
            return Err(left.error);
        }
        match self.failures.len() {
            0 => Ok(()),
            1 => {
                // As context, so a needed login or a locked vault keeps its
                // code.
                let failure = self.failures.remove(0);
                Err(failure
                    .error
                    .context(format!("syncing '{}'", failure.integration)))
            }
            _ => {
                print_failures(self.failures.iter());
                Err(aggregate(&self.failures, total, hints))
            }
        }
    }
}

fn print_failures<'a>(failures: impl Iterator<Item = &'a Failure>) {
    for failure in failures {
        eprintln!(
            "fob: syncing '{}': {:#}",
            failure.integration, failure.error
        );
    }
}

/// Several failures as one: with their code when they share it, as when
/// every sign-in has ended or the one vault is locked, and the values they
/// agree on. `failures` has each with its own.
fn aggregate(failures: &[Failure], total: usize, hints: &crate::LoginHints) -> anyhow::Error {
    let mut codes = failures.iter().map(|f| crate::classify(&f.error, hints));
    let (mut code, mut common) = codes.next().unwrap_or((Code::Other, Default::default()));
    for (other, details) in codes {
        if other != code {
            (code, common) = (Code::Other, Default::default());
            break;
        }
        common.retain(|key, value| details.get(key) == Some(value));
    }
    let message = format!("{} of {total} integrations did not sync", failures.len());
    let rows: Vec<_> = failures.iter().map(|f| f.to_json(hints)).collect();
    let mut error = Coded::new(code, message);
    for (key, value) in common {
        error = error.with(&key, value);
    }
    // Last, so no value the failures share can stand in for their rows.
    error.with("failures", rows).into()
}

impl App {
    pub(crate) async fn sync(
        &mut self,
        names: &[String],
        dry_run: bool,
        json: bool,
    ) -> anyhow::Result<()> {
        // One named twice is synced once.
        let mut seen = std::collections::HashSet::new();
        let names: Vec<String> = names.iter().filter(|n| seen.insert(*n)).cloned().collect();
        if dry_run {
            return self.sync_dry_run(&names, json);
        }
        // Naming integrations leaves the others alone, also those that are
        // gone from the config.
        let everything = names.is_empty();
        let names: Vec<String> = if everything {
            self.config.integrations.keys().cloned().collect()
        } else {
            names
        };
        if names.is_empty() && self.gone()?.is_empty() {
            bail!(
                "no integrations configured in {}",
                paths::config_file()?.display()
            );
        }
        let integrations = names
            .iter()
            .map(|name| Ok((name.clone(), self.config.integration(name)?.clone())))
            .collect::<anyhow::Result<Vec<(String, Integration)>>>()?;
        // Every integration is discovered at once. The ones that need a new
        // sign-in then sign in one at a time, since each may open a browser
        // or ask in the terminal.
        let spinner_label = match integrations.as_slice() {
            [(only, _)] => format!("Syncing profiles for '{only}'..."),
            _ => "Syncing profiles...".to_string(),
        };
        let discover_all =
            futures_util::future::join_all(integrations.iter().map(|(name, integration)| {
                providers::discover(name, integration, self.stored.integrations.get(name))
            }));
        let discovered = if !json {
            crate::login_ui::with_spinner(&spinner_label, discover_all).await
        } else {
            discover_all.await
        };
        let mut found: Vec<(String, Vec<Profile>)> = Vec::new();
        let mut report = Report::default();
        let mut left = false;
        for ((name, integration), result) in integrations.iter().zip(discovered) {
            let result = match result {
                Err(Error::NeedsLogin {
                    integration: login,
                    reason,
                }) if interactive() && !left => match self.sign_in_again(&login, &reason).await {
                    Ok(()) => {
                        let synced = self.stored.integrations.get(name);
                        let discover = providers::discover(name, integration, synced);
                        if !json {
                            crate::login_ui::with_spinner(
                                &format!("Syncing profiles for '{name}'..."),
                                discover,
                            )
                            .await
                            .map_err(anyhow::Error::from)
                        } else {
                            discover.await.map_err(anyhow::Error::from)
                        }
                    }
                    Err(e) => {
                        // Whoever leaves one sign-in is not asked for the next.
                        left = e.is::<ui::Cancelled>();
                        Err(e)
                    }
                },
                other => other.map_err(anyhow::Error::from),
            };
            match result {
                Ok(profiles) => found.push((name.clone(), profiles)),
                Err(e) => report.fails(name, e),
            }
        }
        if names.is_empty() {
            eprintln!(
                "fob: no integrations configured; dropping the profiles of {}",
                self.gone()?.join(", ")
            );
        }
        self.publish(found, everything, &mut report).await?;
        let hints = crate::LoginHints::from_config(&self.config);
        if json {
            println!("{}", serde_json::to_string_pretty(&report.to_json(&hints))?);
        } else {
            for (name, count) in &report.synced {
                crate::login_ui::print_synced(name, *count);
            }
        }
        report.result(&hints)
    }

    /// The synced integrations a full sync drops, as the config no longer
    /// has them.
    fn gone(&self) -> anyhow::Result<Vec<&str>> {
        let mut kept = self.stored.clone();
        kept.prune(&self.config, &active_config_file()?);
        let names = self.stored.integrations.keys().map(String::as_str);
        Ok(names
            .filter(|name| !kept.integrations.contains_key(*name))
            .collect())
    }

    /// Writes what the discoveries that began with `self.stored` found, and
    /// with `prune` drops the integrations removed from the config. One that
    /// another command synced meanwhile is discovered again, as there is no
    /// telling whose result is the newer. What was written and what was not
    /// goes into `report`.
    async fn publish(
        &mut self,
        mut found: Vec<(String, Vec<Profile>)>,
        prune: bool,
        report: &mut Report,
    ) -> anyhow::Result<()> {
        let file = profiles_file()?;
        let config_file = active_config_file()?;
        for attempt in 1.. {
            let (config, since) = (&self.config, &self.stored);
            let names: Vec<String> = found.iter().map(|(name, _)| name.clone()).collect();
            let update = ProfileCache::update(&file, |cache| {
                if prune {
                    cache.prune(config, &config_file);
                }
                let (mut synced, mut outrun) = (Vec::new(), Vec::new());
                for (name, profiles) in found {
                    let count = profiles.len();
                    let found =
                        SyncedProfiles::now(profiles).of(&config.integrations[&name], &config_file);
                    if cache.publish(&name, since.revision_of(&name), found) {
                        synced.push((name, count));
                    } else {
                        outrun.push(name);
                    }
                }
                (synced, outrun)
            });
            let update = match update {
                Ok(update) => update,
                Err(e) => {
                    let (code, _) = omnifob_core::classify(&e);
                    let unsaved = names.into_iter().map(|integration| Failure {
                        integration,
                        found: true,
                        error: Coded::new(code, format!("{e:#}")).into(),
                    });
                    report.failures.extend(unsaved);
                    report.unsaved = Some(e);
                    break;
                }
            };
            // Profiles that went away leave no cached credentials behind.
            providers::forget_removed_credentials(update.before.all(), update.after.all());
            let before = update.before.integrations.into_keys();
            let dropped = before.filter(|name| !update.after.integrations.contains_key(name));
            report.dropped.extend(dropped);
            self.reload(update.after);
            let (synced, outrun) = update.value;
            report.synced.extend(synced);
            found = Vec::new();
            for name in outrun {
                if attempt == PUBLISH_ATTEMPTS {
                    let busy = Coded::new(
                        Code::Busy,
                        "other commands keep syncing it at the same time; try again",
                    )
                    .with("integration", name.as_str());
                    report.failures.push(Failure {
                        integration: name,
                        found: true,
                        error: busy.into(),
                    });
                    continue;
                }
                let synced = self.stored.integrations.get(&name);
                match providers::discover(&name, self.config.integration(&name)?, synced).await {
                    Ok(profiles) => found.push((name, profiles)),
                    Err(e) => report.fails(&name, e),
                }
            }
            if found.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Evaluates the configured rules offline against cached discovery results
    /// and prints the resulting profiles and diff against the current cache.
    fn sync_dry_run(&self, names: &[String], json: bool) -> anyhow::Result<()> {
        let all = names.is_empty();
        let target_names: Vec<String> = if all {
            self.config.integrations.keys().cloned().collect()
        } else {
            names.to_vec()
        };
        if target_names.is_empty() && self.gone()?.is_empty() {
            bail!(
                "no integrations configured in {}",
                paths::config_file()?.display()
            );
        }
        let integrations = target_names
            .iter()
            .map(|name| Ok((name.clone(), self.config.integration(name)?.clone())))
            .collect::<anyhow::Result<Vec<(String, Integration)>>>()?;

        let mut before_map: BTreeMap<String, Profile> = BTreeMap::new();
        let mut after_map: BTreeMap<String, Profile> = BTreeMap::new();
        let mut unsynced: Vec<String> = Vec::new();

        for (name, integration) in &integrations {
            let evaluating = || format!("evaluating '{name}'");
            let after = match self.stored.integrations.get(name) {
                Some(synced) => {
                    let after =
                        providers::active(name, integration, synced).with_context(evaluating)?;
                    // What it has now is unknown, and so is what went away.
                    if after.is_some() {
                        for profile in &synced.profiles {
                            before_map.insert(profile.id.clone(), profile.clone());
                        }
                    }
                    after
                }
                None => {
                    let offline = providers::discover_offline(name, integration, &[])
                        .with_context(evaluating)?;
                    (!offline.needs_sync).then_some(offline.profiles)
                }
            };
            match after {
                Some(profiles) => {
                    after_map.extend(profiles.into_iter().map(|p| (p.id.clone(), p)));
                }
                None => unsynced.push(name.clone()),
            }
        }
        // When syncing everything, integrations removed from the config drop
        // their cached profiles, so mark them as removed too.
        if all {
            for name in self.gone()? {
                for profile in &self.stored.integrations[name].profiles {
                    before_map.insert(profile.id.clone(), profile.clone());
                }
            }
        }

        let mut ids: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        ids.extend(before_map.keys().map(String::as_str));
        ids.extend(after_map.keys().map(String::as_str));

        let mut added = 0usize;
        let mut removed = 0usize;
        let mut changed = 0usize;
        let mut unchanged = 0usize;
        let mut changes_json: Vec<serde_json::Value> = Vec::new();
        let mut lines: Vec<(&'static str, &str)> = Vec::new();

        for id in ids {
            match (before_map.get(id), after_map.get(id)) {
                (None, Some(after)) => {
                    added += 1;
                    lines.push(("+", id));
                    changes_json.push(serde_json::json!({
                        "status": "added",
                        "id": id,
                        "integration": after.integration,
                        "after": after,
                    }));
                }
                (Some(before), None) => {
                    removed += 1;
                    lines.push(("-", id));
                    changes_json.push(serde_json::json!({
                        "status": "removed",
                        "id": id,
                        "integration": before.integration,
                        "before": before,
                    }));
                }
                (Some(before), Some(after)) if before != after => {
                    changed += 1;
                    lines.push(("~", id));
                    changes_json.push(serde_json::json!({
                        "status": "changed",
                        "id": id,
                        "integration": after.integration,
                        "before": before,
                        "after": after,
                    }));
                }
                (Some(_), Some(_)) => {
                    unchanged += 1;
                    lines.push((" ", id));
                }
                (None, None) => unreachable!(),
            }
        }

        if json {
            let profiles: Vec<&Profile> = after_map.values().collect();
            let value = serde_json::json!({
                "dry_run": true,
                "profiles": profiles,
                "changes": changes_json,
                "unsynced": unsynced,
                "warnings": crate::logging::warnings_json(),
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            return Ok(());
        }
        for name in &unsynced {
            eprintln!(
                "fob: '{name}' has not been synced the way it signs in now; only `fob sync {name}` can tell its profiles"
            );
        }
        for (marker, id) in lines {
            println!("{marker} {id}");
        }
        eprintln!(
            "fob: dry run: {unchanged} unchanged, {added} added, {removed} removed, {changed} changed (no changes written)"
        );
        Ok(())
    }

    /// Discovers the profiles of integrations never synced, or not since they
    /// sign in elsewhere. One that cannot
    /// be synced (not signed in, offline) is skipped rather than failing a
    /// command that may not need it, and is tried again next time; the
    /// caller decides whether the skips are worth a note.
    pub(crate) async fn ensure_synced(&mut self) -> anyhow::Result<Skipped> {
        let missing: Vec<String> = self
            .config
            .integrations
            .keys()
            .filter(|name| !self.cache.integrations.contains_key(*name))
            .cloned()
            .collect();
        let mut skipped = Skipped::default();
        if missing.is_empty() {
            return Ok(skipped);
        }
        let integrations = missing
            .iter()
            .map(|name| self.config.integration(name))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let discovered = futures_util::future::join_all(missing.iter().zip(&integrations).map(
            |(name, integration)| {
                providers::discover(name, integration, self.stored.integrations.get(name))
            },
        ))
        .await;
        let mut found = Vec::new();
        for (name, result) in missing.iter().zip(discovered) {
            match result {
                Ok(profiles) => {
                    eprintln!("fob: {name}: {}", crate::profiles_count(profiles.len()));
                    found.push((name, profiles));
                }
                Err(Error::NeedsLogin { .. }) => skipped.0.push(SkippedEntry {
                    integration: name.clone(),
                    message: format!("skipping '{name}': not signed in (`fob login {name}`)"),
                    run: Some(format!("fob login {name}")),
                }),
                Err(e) => skipped.0.push(SkippedEntry {
                    integration: name.clone(),
                    message: format!("skipping '{name}': {e:#}"),
                    run: None,
                }),
            }
        }
        if !found.is_empty() {
            let config_file = active_config_file()?;
            let (config, since) = (&self.config, &self.stored);
            let update = ProfileCache::update(&profiles_file()?, |cache| {
                for (name, profiles) in found {
                    let found =
                        SyncedProfiles::now(profiles).of(&config.integrations[name], &config_file);
                    // One synced by another command meanwhile is as good.
                    cache.publish(name, since.revision_of(name), found);
                }
            })?;
            self.reload(update.after);
        }
        Ok(skipped)
    }

    pub(crate) async fn list(
        &mut self,
        query: Option<&str>,
        json: bool,
        expand: bool,
        account: Option<&str>,
    ) -> anyhow::Result<()> {
        self.ensure_synced().await?.report();
        // The skill has agents start here, so an out-of-date copy of it,
        // which teaches commands and messages that changed, is noticed.
        if agent::active() {
            for problem in crate::skill::installed()
                .iter()
                .filter_map(crate::skill::Copy::problem)
            {
                eprintln!("fob: {problem}");
            }
        }
        self.warn_of_reachable_exclusions();
        let plain_ids = !json && !std::io::stdout().is_terminal() && !agent::active();
        let (profiles, sign_ins) = self.list_profiles(query, account, !plain_ids)?;
        let via = |p: &Profile| self.via_profile(p);
        // An agent sees every profile, so it can tell the user which one to
        // open to it, but the ones `[agent] profiles` keeps from it are
        // marked, so it does not try them.
        let marks = agent::active() && self.config.agent.restricts();
        let closed = |p: &Profile| marks && !self.config.agent.allows(&p.id);
        if json {
            let rows = profiles
                .iter()
                .map(|p| {
                    let mut row = serde_json::to_value(p)?;
                    let found = labels::of(&self.config, p);
                    row["env"] = found.env.as_ref().map(|(env, _)| env.as_str()).into();
                    row["env_source"] = found.env.as_ref().map(|(_, s)| s.as_str()).into();
                    row["access"] = found.access.map(|(a, _)| a.as_str()).into();
                    row["access_source"] = found.access.map(|(_, s)| s.as_str()).into();
                    row["sign_in"] = sign_ins[p.integration.as_str()].as_str().into();
                    if let Some(via) = via(p) {
                        row["via"] = via.into();
                    }
                    if marks {
                        row["open_to_agents"] = (!closed(p)).into();
                    }
                    Ok(row)
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let value = serde_json::json!({
                "profiles": rows,
                "warnings": crate::logging::warnings_json(),
            });
            println!("{}", serde_json::to_string_pretty(&value)?);
            return Ok(());
        }
        // Plain ids for scripts (`fob list | fzf`); labels and notes for
        // people at a terminal and for agents.
        if plain_ids {
            for profile in profiles {
                println!("{}", profile.id);
            }
            return Ok(());
        }
        if crate::stdout_interactive() {
            self.print_list_interactive(
                &profiles,
                &sign_ins,
                account.is_some(),
                query.is_some(),
                expand,
                closed,
                via,
            );
            return Ok(());
        }
        let mut guessed = false;
        let rows: Vec<[String; 4]> = profiles
            .iter()
            .map(|p| {
                let found = labels::of(&self.config, p);
                let mut mark = |source: labels::Source| {
                    if source == labels::Source::Name {
                        guessed = true;
                        "?"
                    } else {
                        ""
                    }
                };
                let env = found
                    .env
                    .as_ref()
                    .map(|(env, source)| format!("{env}{}", mark(*source)))
                    .unwrap_or_default();
                let access = found
                    .access
                    .map(|(access, source)| format!("{}{}", access.as_str(), mark(source)))
                    .unwrap_or_default();
                let mut notes = Vec::new();
                match sign_ins[p.integration.as_str()] {
                    SignInState::SignedIn => {}
                    state => notes.push(state.describe().to_string()),
                }
                if closed(p) {
                    notes.push("not open to agents".to_string());
                }
                if let Some(via) = via(p) {
                    notes.push(format!("via {via}"));
                }
                let notes = if notes.is_empty() {
                    String::new()
                } else {
                    format!("({})", notes.join(", "))
                };
                [p.id.clone(), env, access, notes]
            })
            .collect();
        let widths: Vec<usize> = (0..4)
            .map(|i| {
                rows.iter()
                    .map(|r| crate::ui::width(&r[i]))
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        for row in &rows {
            let mut line = String::new();
            for (i, cell) in row.iter().enumerate() {
                // Columns no profile has are left out.
                if widths[i] == 0 {
                    continue;
                }
                line.push_str(&format!("{}  ", crate::ui::pad(cell, widths[i])));
            }
            println!("{}", line.trim_end());
        }
        if guessed {
            eprintln!(
                "fob: ? marks a guess from the profile's name; [[labels]] in the config states them"
            );
        }
        Ok(())
    }

    /// Renders `fob list` in an interactive terminal using the shared
    /// `ui::Palette`, left state markers and provider display names.
    #[allow(clippy::too_many_arguments)]
    fn print_list_interactive<'a>(
        &self,
        profiles: &[&'a Profile],
        sign_ins: &HashMap<&str, SignInState>,
        by_account: bool,
        has_query: bool,
        expand: bool,
        closed: impl Fn(&Profile) -> bool,
        via: impl Fn(&Profile) -> Option<String>,
    ) {
        let rows: Vec<InteractiveListRow<'a>> = profiles
            .iter()
            .map(|p| {
                let found = labels::of(&self.config, p);
                let env = found
                    .env
                    .map(|(env, source)| (env, source == labels::Source::Name));
                let access = found
                    .access
                    .map(|(access, source)| (access, source == labels::Source::Name));
                let mut notes = Vec::new();
                if closed(p) {
                    notes.push("not open to agents".to_string());
                }
                if let Some(via) = via(p) {
                    notes.push(format!("via {via}"));
                }
                let integration = self.config.integrations.get(&p.integration);
                InteractiveListRow {
                    integration: &p.integration,
                    provider: integration.map(provider_name).unwrap_or_default(),
                    tint: integration.and_then(provider_tint),
                    state: sign_ins[p.integration.as_str()],
                    id: &p.id,
                    env,
                    access,
                    extra: notes.join(", "),
                }
            })
            .collect();

        let (rendered, guessed) = format_list_interactive(
            &rows,
            by_account,
            has_query,
            expand,
            crate::ui::Palette::detect_stdout(),
        );
        print!("{rendered}");

        if guessed {
            let _ = std::io::stdout().flush();
            let p_err = crate::ui::Palette::detect();
            eprintln!(
                "\n{}· ? marks a guess from the profile's name. Set [[labels]] in the config.{}",
                p_err.muted(),
                p_err.reset(),
            );
        }
    }

    /// Filters and orders profiles for `fob list`, reading sign-in state only
    /// for retained integrations (and only when needed for ordering or output).
    fn list_profiles(
        &self,
        query: Option<&str>,
        account: Option<&str>,
        need_sign_in: bool,
    ) -> anyhow::Result<(Vec<&Profile>, HashMap<&str, SignInState>)> {
        let mut profiles: Vec<&Profile> = match query {
            Some(q) => self.cache.find(q),
            None => self.cache.all().collect(),
        };
        let mut sign_ins: HashMap<&str, SignInState> = HashMap::new();
        if let Some(account) = account {
            let account = self.account_of(account)?;
            profiles.retain(|p| p.target.account_id() == Some(account.as_str()));
            // Least access first, so the next role up follows the one
            // denied. A profile without a label may be anything, so it
            // comes last rather than first.
            let rank = |p: &&Profile| match labels::of(&self.config, p).access {
                Some((a, _)) => (false, Some(a)),
                None => (true, None),
            };
            profiles.sort_by_key(|p| rank(p));
            if need_sign_in {
                for profile in &profiles {
                    sign_ins
                        .entry(profile.integration.as_str())
                        .or_insert_with(|| sign_in_state(&self.config, &profile.integration));
                }
            }
        } else {
            for profile in &profiles {
                sign_ins
                    .entry(profile.integration.as_str())
                    .or_insert_with(|| sign_in_state(&self.config, &profile.integration));
            }
            // Integrations that can be used now come first, so a long list
            // of signed-out ones does not bury them; the sort is stable, so
            // each keeps its alphabetical order.
            profiles.sort_by_key(|p| sign_ins[p.integration.as_str()].order());
        }
        Ok((profiles, sign_ins))
    }

    /// The account `account` names for `fob list --account`: itself when a
    /// profile acts in it, else the account of the one profile it matches.
    fn account_of(&self, account: &str) -> anyhow::Result<String> {
        if self
            .cache
            .all()
            .any(|p| p.target.account_id() == Some(account))
        {
            return Ok(account.to_string());
        }
        let found = self.cache.find(account);
        match found.as_slice() {
            [profile] => profile
                .target
                .account_id()
                .map(str::to_string)
                .with_context(|| format!("{} has no account", profile.id)),
            [] => Err(Coded::new(
                Code::ProfileNotFound,
                format!("no profile or account matches '{account}'; see `fob list`"),
            )
            .with("query", account)
            .into()),
            many => Err(Coded::new(
                Code::ProfileAmbiguous,
                format!(
                    "'{account}' matches {} profiles; give an account ID or a full profile id",
                    many.len()
                ),
            )
            .with("query", account)
            .with("candidates", candidate_ids(many))
            .into()),
        }
    }

    /// Warns (for people, not agents) when `[agent]` keeps a chained or
    /// cross-partition role from agents but leaves them the role it is
    /// reached from, with no scope-down policy for it: an agent holding that
    /// role's credentials can call `sts:AssumeRole` (chained) or
    /// `sts:GetWebIdentityToken` (cross-partition) itself, and a scope-down
    /// does not follow into the new session.
    fn warn_of_reachable_exclusions(&self) {
        if agent::active() || !self.config.agent.restricts() {
            return;
        }
        let mut chained: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut cross_partition: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for profile in self.cache.all() {
            if self.config.agent.allows(&profile.id) {
                continue;
            }
            let Some(via) = self.via_profile(profile) else {
                continue;
            };
            if self.config.agent.allows(&via)
                && matches!(self.config.agent.aws_policy_for(&via), Ok(None))
            {
                match profile.target {
                    Target::AwsChained { .. } => {
                        chained.entry(via).or_default().push(profile.id.clone());
                    }
                    Target::AwsCrossPartition { .. } => {
                        cross_partition
                            .entry(via)
                            .or_default()
                            .push(profile.id.clone());
                    }
                    _ => {}
                }
            }
        }
        let format_kept = |kept: &[String]| match kept {
            [one] => one.clone(),
            more => format!("{} profiles ({})", more.len(), more.join(", ")),
        };
        for (via, kept) in chained {
            tracing::warn!(
                "{via} is open to agents and may assume {} that [agent] keeps from them; deny \
                 sts:AssumeRole* for it in [[agent.aws_policies]], or keep it from agents too",
                format_kept(&kept)
            );
        }
        for (via, kept) in cross_partition {
            tracing::warn!(
                "{via} is open to agents and may reach {} that [agent] keeps from them; deny \
                 sts:GetWebIdentityToken for it in [[agent.aws_policies]], or keep it from agents too",
                format_kept(&kept)
            );
        }
    }

    /// The id of the profile a chained or cross-partition profile is
    /// reached from, when that Identity Center role is a profile too.
    fn via_profile(&self, profile: &Profile) -> Option<String> {
        let (via_account, via_role) = providers::via_role(&self.config, profile)?;
        self.cache
            .all()
            .find(|p| {
                p.integration == profile.integration
                    && matches!(&p.target, Target::Aws { account_id, role_name, .. }
                        if *account_id == via_account && *role_name == via_role)
            })
            .map(|p| p.id.clone())
    }

    /// Resolves a profile query, asking the user to pick when it is missing
    /// or ambiguous and a terminal is available. Under an agent the query must
    /// be a full profile id that `[agent] profiles` allows, so a command does
    /// what it says and permission rules can match it; `--account-id` and
    /// `--role` count when they name one profile.
    pub(crate) async fn select<'a>(
        &mut self,
        pick: impl Into<Pick<'a>>,
    ) -> anyhow::Result<Profile> {
        let pick = pick.into();
        let skipped = self.ensure_synced().await?;
        self.select_prepared(pick, &skipped)
    }

    /// Resolves a profile query against the already-synced active cache,
    /// without calling [`App::ensure_synced`] again.
    pub(crate) fn select_prepared<'a>(
        &self,
        pick: impl Into<Pick<'a>>,
        skipped: &Skipped,
    ) -> anyhow::Result<Profile> {
        let pick = pick.into();
        let mut query = pick.query;
        let mut from_directory = None;
        if query.is_none() && !pick.by_account() && pick.directory_default {
            from_directory = self.directory_default()?;
            if let Some((dir, id)) = &from_directory {
                // A default that is gone, or kept from agents, says so before
                // an agent is asked to name it.
                if !self.cache.all().any(|p| p.id == *id) {
                    return Err(Coded::new(
                        Code::ProfileNotFound,
                        format!(
                            "{id}, the default profile of {dir} in [directories], is not a profile; see `fob list`"
                        ),
                    )
                    .with("query", id.as_str())
                    .into());
                }
                if agent::active() && !self.config.agent.allows(id) {
                    return Err(Coded::new(
                        Code::NotOpenToAgents,
                        format!(
                            "{id}, this directory's default ({dir}), is not open to agents; ask the user to run the command or to give agents access"
                        ),
                    )
                    .with("profile", id.as_str())
                    .into());
                }
                if agent::active() {
                    return Err(Coded::new(
                        Code::ProfileAmbiguous,
                        format!(
                            "name a profile by its full id; this directory's default ({dir}) is {id}"
                        ),
                    )
                    .with("matches", 1)
                    .with("candidates", vec![id.clone()])
                    .into());
                }
            }
        }
        if let Some((_, id)) = &from_directory {
            query = Some(id.as_str());
        }
        let mut candidates: Vec<&Profile> = match query {
            Some(q) => self.cache.find(q),
            None => self.cache.all().filter(|p| pick.matches(p)).collect(),
        };
        let precise = pick.by_account() && candidates.len() == 1;
        let query_text = if pick.by_account() {
            Some(pick.describe())
        } else {
            query.map(str::to_string)
        };
        let query = query_text.as_deref();
        // Recently used profiles first, in the picker and in error messages.
        History::load(&history::file()?).sort_recent_first(&mut candidates, |p| p.id.as_str());
        if candidates.is_empty() {
            // Only now can a skipped integration be the reason.
            skipped.report();
        }
        // The failure for a query that names no single profile, with the
        // candidates a caller can choose from.
        let ambiguous = |message: String| -> anyhow::Error {
            let mut error = Coded::new(Code::ProfileAmbiguous, message)
                .with("matches", candidates.len())
                .with("candidates", candidate_ids(&candidates));
            if let Some(q) = query {
                error = error.with("query", q);
            }
            error.into()
        };
        let profile = match candidates.as_slice() {
            [] if query.is_some() => {
                let q = query.unwrap_or_default();
                return Err(Coded::new(
                    Code::ProfileNotFound,
                    format!("no profile matches '{q}'; see `fob list`"),
                )
                .with("query", q)
                .into());
            }
            [] => {
                return Err(Coded::new(
                    Code::ProfileNotFound,
                    "no profiles yet; run `fob login <integration>`",
                )
                .into());
            }
            [one] if !agent::active() || precise || query == Some(one.id.as_str()) => {
                (*one).clone()
            }
            _ if agent::active() => {
                return Err(ambiguous(match query {
                    None => "name a profile by its full id; `fob list` shows them".to_string(),
                    Some(q) => format!(
                        "name the profile by its full id: '{q}' matches {}",
                        listing(&candidates)
                    ),
                }));
            }
            _ if !interactive() => {
                return Err(ambiguous(match query {
                    None => "name a profile; `fob list` shows them".to_string(),
                    Some(q) => format!("'{q}' matches {}; name one in full", listing(&candidates)),
                }));
            }
            _ => {
                let mut sign_ins: HashMap<&str, SignInState> = HashMap::new();
                for profile in &candidates {
                    sign_ins
                        .entry(profile.integration.as_str())
                        .or_insert_with(|| sign_in_state(&self.config, &profile.integration));
                }
                let names = aligned(
                    candidates
                        .iter()
                        .map(|p| p.id.split('/').map(str::to_string).collect())
                        .collect(),
                );
                let mut per_integration_details: HashMap<&str, Vec<(usize, Vec<String>)>> =
                    HashMap::new();
                for (i, p) in candidates.iter().enumerate() {
                    let found = labels::of(&self.config, p);
                    let mark = |source: labels::Source| {
                        if source == labels::Source::Name {
                            "?"
                        } else {
                            ""
                        }
                    };
                    per_integration_details
                        .entry(p.integration.as_str())
                        .or_default()
                        .push((
                            i,
                            vec![
                                p.target.account_id().unwrap_or_default().to_string(),
                                found
                                    .env
                                    .map(|(env, src)| format!("{env}{}", mark(src)))
                                    .unwrap_or_default(),
                                found
                                    .access
                                    .map(|(access, src)| {
                                        format!("{}{}", access.as_str(), mark(src))
                                    })
                                    .unwrap_or_default(),
                                self.via_profile(p)
                                    .map(|via| format!("via {via}"))
                                    .unwrap_or_default(),
                            ],
                        ));
                }
                let mut details = vec![String::new(); candidates.len()];
                for group in per_integration_details.into_values() {
                    let indices: Vec<usize> = group.iter().map(|(i, _)| *i).collect();
                    let cols: Vec<Vec<String>> = group.into_iter().map(|(_, c)| c).collect();
                    for (i, line) in indices.into_iter().zip(aligned(cols)) {
                        details[i] = line;
                    }
                }
                let choices: Vec<Choice> = candidates
                    .iter()
                    .zip(names.into_iter().zip(details))
                    .map(|(p, (name, detail))| {
                        let state = sign_ins[p.integration.as_str()];
                        Choice::new(name)
                            .detail(detail)
                            .tint(
                                self.config
                                    .integrations
                                    .get(&p.integration)
                                    .and_then(provider_tint),
                            )
                            .state(state.tone(), state.describe())
                            .state_compact(state.short_describe())
                    })
                    .collect();
                let picked = Picker {
                    title: "Profiles",
                    prompt: "Pick a profile.",
                    enter: "use",
                    search: true,
                    start: None,
                    sorts: vec![
                        Sort::by_key("recent use", &candidates, |_| ()),
                        Sort::by_key("name", &candidates, |p| p.id.to_lowercase()),
                        Sort::by_key("sign-in", &candidates, |p| {
                            sign_ins[p.integration.as_str()].order()
                        }),
                    ],
                }
                .pick(&choices)?
                .ok_or_else(|| ui::cancelled("No profile picked."))?;
                candidates[picked].clone()
            }
        };
        if agent::active() && !self.config.agent.allows(&profile.id) {
            return Err(Coded::new(
                Code::NotOpenToAgents,
                format!(
                    "{} is not open to agents; ask the user to run the command or to give agents access",
                    profile.id
                ),
            )
            .with("profile", profile.id.as_str())
            .into());
        }
        Ok(profile)
    }
}

impl App {
    /// The `[directories]` entry for the working directory: the directory
    /// as configured and its profile id.
    fn directory_default(&self) -> anyhow::Result<Option<(String, String)>> {
        if self.config.directories.is_empty() {
            return Ok(None);
        }
        let cwd = std::env::current_dir().context("reading the working directory")?;
        Ok(self
            .config
            .directory_profile(&cwd, std::env::home_dir().as_deref())
            .map(|(dir, id)| (dir.to_string(), id.to_string())))
    }
}

/// How a command names its profile: words of its id, or the account and
/// role, or nothing (a directory's default when the command takes one, else
/// the picker).
#[derive(Default)]
pub(crate) struct Pick<'a> {
    pub(crate) query: Option<&'a str>,
    pub(crate) account_id: Option<&'a str>,
    pub(crate) role: Option<&'a str>,
    /// Whether, with nothing named, `[directories]` gives the profile.
    pub(crate) directory_default: bool,
}

impl<'a> From<Option<&'a str>> for Pick<'a> {
    fn from(query: Option<&'a str>) -> Self {
        Self {
            query,
            ..Self::default()
        }
    }
}

impl Pick<'_> {
    pub(crate) fn by_account(&self) -> bool {
        self.account_id.is_some() || self.role.is_some()
    }

    /// Whether a profile is named, by words of its id or by account and role.
    pub(crate) fn names_profile(&self) -> bool {
        self.query.is_some() || self.by_account()
    }

    /// Whether `profile` is in the account and has the role asked for. The
    /// account is the provider's (AWS account, Azure subscription, Google
    /// project, Cloudflare account); the role is the last part of the id (a
    /// role, a Cloudflare template), ignoring case.
    fn matches(&self, profile: &Profile) -> bool {
        let account = self.account_id.is_none_or(|wanted| {
            profile
                .target
                .account_id()
                .is_some_and(|id| id.eq_ignore_ascii_case(wanted.trim()))
        });
        let role = self.role.is_none_or(|wanted| {
            let leaf = profile.id.rsplit('/').next().unwrap_or_default();
            let role_name = match &profile.target {
                omnifob_core::Target::Aws { role_name, .. } => role_name.as_str(),
                _ => leaf,
            };
            leaf.eq_ignore_ascii_case(wanted) || role_name.eq_ignore_ascii_case(wanted)
        });
        account && role
    }

    /// The account and role asked for, for messages.
    fn describe(&self) -> String {
        match (self.account_id, self.role) {
            (Some(account), Some(role)) => format!("--account-id {account} --role {role}"),
            (Some(account), None) => format!("--account-id {account}"),
            (None, Some(role)) => format!("--role {role}"),
            (None, None) => String::new(),
        }
    }
}

/// Whether an integration's sign-in can give credentials, as `fob list`
/// reports it for each profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInState {
    SignedIn,
    /// The token expired and renews only while a session fob cannot see
    /// lasts; `fob check` asks the provider.
    NeedsCheck,
    SignedOut,
    /// The stored sign-in could not be read (a locked vault).
    Unknown,
}

impl SignInState {
    /// Where `fob list` puts the integration's profiles: usable ones first,
    /// then ones that may need a sign-in again, then signed-out ones. A
    /// session whose token needs renewing stays near the top, since it is
    /// still in use.
    pub(crate) fn order(self) -> u8 {
        match self {
            SignInState::SignedIn => 0,
            SignInState::NeedsCheck => 1,
            SignInState::SignedOut => 2,
            SignInState::Unknown => 3,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            SignInState::SignedIn => "signed_in",
            SignInState::NeedsCheck => "needs_check",
            SignInState::SignedOut => "signed_out",
            SignInState::Unknown => "unknown",
        }
    }

    pub(crate) fn tone(self) -> Tone {
        match self {
            SignInState::SignedIn => Tone::Good,
            SignInState::NeedsCheck | SignInState::Unknown => Tone::Warn,
            SignInState::SignedOut => Tone::Off,
        }
    }

    pub(crate) fn describe(self) -> &'static str {
        match self {
            SignInState::SignedIn => "signed in",
            SignInState::NeedsCheck => "sign-in may have ended",
            SignInState::SignedOut => "signed out",
            SignInState::Unknown => "sign-in unreadable",
        }
    }

    pub(crate) fn short_describe(self) -> &'static str {
        match self {
            SignInState::SignedIn | SignInState::SignedOut => "",
            SignInState::NeedsCheck => "check",
            SignInState::Unknown => "unreadable",
        }
    }
}

pub(crate) fn sign_in_state(config: &omnifob_core::Config, integration: &str) -> SignInState {
    let Ok(found) = config.integration(integration) else {
        return SignInState::Unknown;
    };
    match providers::sign_in(integration, found).map(|s| s.standing(Timestamp::now())) {
        Ok(providers::Standing::SignedIn) => SignInState::SignedIn,
        Ok(providers::Standing::NeedsCheck) => SignInState::NeedsCheck,
        Ok(providers::Standing::SignedOut) => SignInState::SignedOut,
        Err(_) => SignInState::Unknown,
    }
}

/// Whether an environment label is production's, which `fob list` marks.
fn is_production(env: &str) -> bool {
    let env = env.trim().trim_end_matches('?');
    env.eq_ignore_ascii_case("prod") || env.eq_ignore_ascii_case("production")
}

struct SkippedEntry {
    integration: String,
    message: String,
    run: Option<String>,
}

/// Integrations [`App::ensure_synced`] could not sync, ready to warn about.
#[derive(Default)]
#[must_use]
pub(crate) struct Skipped(Vec<SkippedEntry>);

impl Skipped {
    /// Fails when `block`, omnifob's part of the AWS config at `path`, has
    /// profiles of a skipped integration: they may well work, and writing
    /// the block again would delete them.
    pub(crate) fn keep_exported(&self, block: &str, path: &std::path::Path) -> anyhow::Result<()> {
        let Some(entry) = self
            .0
            .iter()
            .find(|entry| block.contains(&format!(" creds {}/", entry.integration)))
        else {
            return Ok(());
        };
        let name = entry.integration.as_str();
        let fix = entry.run.as_ref().map_or_else(
            || "try again".to_string(),
            |run| format!("run `{run}` first"),
        );
        let message = format!(
            "nothing was written: {} has profiles of '{name}', which could not be looked up and would be lost; {fix}, or `fob remove {name}` if you no longer use it",
            path.display()
        );
        let Some(run) = &entry.run else {
            bail!(message);
        };
        Err(Coded::new(Code::LoginRequired, message)
            .with("integration", name)
            .with("run", run.as_str())
            .into())
    }

    /// Emits each skipped integration as a warning.
    pub(crate) fn report(&self) {
        for entry in &self.0 {
            if let Some(run) = &entry.run {
                tracing::warn!(
                    integration = entry.integration.as_str(),
                    run = run.as_str(),
                    "{}",
                    entry.message
                );
            } else {
                tracing::warn!(
                    integration = entry.integration.as_str(),
                    "{}",
                    entry.message
                );
            }
        }
    }
}

/// Each row's cells in columns as wide as their longest cell, so a long list
/// is easy to scan. A column that is empty in every row takes no room.
fn aligned(rows: Vec<Vec<String>>) -> Vec<String> {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|i| {
            rows.iter()
                .filter_map(|row| row.get(i))
                .map(|cell| crate::ui::width(cell))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (cell, &width) in row.iter().zip(&widths).filter(|(_, width)| **width > 0) {
                line.push_str(&crate::ui::pad(cell, width));
                line.push_str("  ");
            }
            line.trim_end().to_string()
        })
        .collect()
}

/// The ids a caller can pick from, as many as [`listing`] shows.
fn candidate_ids(profiles: &[&Profile]) -> Vec<String> {
    profiles.iter().take(LISTED).map(|p| p.id.clone()).collect()
}

/// How many profiles an error lists.
const LISTED: usize = 10;

/// "3 profiles: a, b, c", up to ten ids, then how many more.
fn listing(profiles: &[&Profile]) -> String {
    const SHOWN: usize = LISTED;
    let ids: Vec<&str> = profiles.iter().take(SHOWN).map(|p| p.id.as_str()).collect();
    let more = profiles.len().saturating_sub(SHOWN);
    let noun = if profiles.len() == 1 {
        "profile"
    } else {
        "profiles"
    };
    let mut text = format!("{} {noun}: {}", profiles.len(), ids.join(", "));
    if more > 0 {
        text.push_str(&format!(", and {more} more"));
    }
    text
}

struct InteractiveListRow<'a> {
    integration: &'a str,
    provider: String,
    tint: Option<crate::picker::Tint>,
    state: SignInState,
    id: &'a str,
    env: Option<(String, bool)>,
    access: Option<(Access, bool)>,
    extra: String,
}

impl InteractiveListRow<'_> {
    fn has_guess(&self) -> bool {
        self.env.as_ref().is_some_and(|(_, g)| *g) || self.access.is_some_and(|(_, g)| g)
    }

    fn env_width(&self) -> usize {
        self.env
            .as_ref()
            .map_or(0, |(text, g)| crate::ui::width(text) + usize::from(*g))
    }

    fn access_width(&self) -> usize {
        self.access
            .map_or(0, |(access, g)| access.as_str().len() + usize::from(g))
    }
}

fn push_env_cell(
    out: &mut String,
    env: Option<&(String, bool)>,
    col_width: usize,
    has_after: bool,
    signed_out: bool,
    p: ui::Palette,
) {
    match env {
        Some((text, is_guess)) => {
            let visible = crate::ui::width(text) + usize::from(*is_guess);
            let pad_len = if has_after {
                col_width.saturating_sub(visible)
            } else {
                0
            };
            let q = if *is_guess {
                format!("{}?{}", p.muted(), p.reset())
            } else {
                String::new()
            };
            if !signed_out && is_production(text) {
                out.push_str(&format!("{}{}{text}{}{q}", p.bold(), p.danger(), p.reset()));
            } else {
                out.push_str(&format!("{}{text}{}{q}", p.muted(), p.reset()));
            }
            out.push_str(&" ".repeat(pad_len));
        }
        None if has_after => out.push_str(&" ".repeat(col_width)),
        None => {}
    }
}

fn push_access_cell(
    out: &mut String,
    access: Option<(Access, bool)>,
    col_width: usize,
    has_after: bool,
    signed_out: bool,
    p: ui::Palette,
) {
    match access {
        Some((access, is_guess)) => {
            let text = access.as_str();
            let visible = text.len() + usize::from(is_guess);
            let pad_len = if has_after {
                col_width.saturating_sub(visible)
            } else {
                0
            };
            let q = if is_guess {
                format!("{}?{}", p.muted(), p.reset())
            } else {
                String::new()
            };
            if signed_out {
                out.push_str(&format!("{}{text}{}{q}", p.muted(), p.reset()));
            } else {
                match access {
                    Access::Admin => out.push_str(&format!("{}{text}{}{q}", p.code(), p.reset())),
                    Access::Write => out.push_str(&format!("{text}{q}")),
                    Access::Read => out.push_str(&format!("{}{text}{}{q}", p.muted(), p.reset())),
                }
            }
            out.push_str(&" ".repeat(pad_len));
        }
        None if has_after => out.push_str(&" ".repeat(col_width)),
        None => {}
    }
}

/// Pure formatter for interactive `fob list` stdout, returning `(output, has_visible_guess)`.
fn format_list_interactive(
    rows: &[InteractiveListRow<'_>],
    by_account: bool,
    has_query: bool,
    expand: bool,
    p: ui::Palette,
) -> (String, bool) {
    use std::fmt::Write as _;

    if rows.is_empty() {
        return (String::new(), false);
    }
    let mut out = String::new();
    let mut guessed = false;

    // `--account` preserves access ranking across integrations without regrouping or collapsing.
    if by_account {
        let id_width = rows.iter().map(|r| ui::width(r.id)).max().unwrap_or(0);
        let env_width = rows
            .iter()
            .map(InteractiveListRow::env_width)
            .max()
            .unwrap_or(0);
        let access_width = rows
            .iter()
            .map(InteractiveListRow::access_width)
            .max()
            .unwrap_or(0);
        for row in rows {
            guessed |= row.has_guess();
            let (dot, dot_color) = p.dot(row.state.tone());
            let signed_out = row.state == SignInState::SignedOut;
            let mut notes = Vec::new();
            if !row.extra.is_empty() {
                notes.push(row.extra.as_str());
            }
            if row.state != SignInState::SignedIn {
                notes.push(row.state.describe());
            }
            let notes = notes.join(", ");
            let has_after_id = row.env.is_some() || row.access.is_some() || !notes.is_empty();
            let mut line = format!("{dot_color}{dot}{} ", p.reset());
            let id_text = if has_after_id {
                ui::pad(row.id, id_width)
            } else {
                row.id.to_string()
            };
            if signed_out {
                line.push_str(&format!("{}{id_text}{}", p.muted(), p.reset()));
            } else {
                line.push_str(&id_text);
            }
            if env_width > 0 && has_after_id {
                line.push_str("  ");
                let has_after_env = row.access.is_some() || !notes.is_empty();
                push_env_cell(
                    &mut line,
                    row.env.as_ref(),
                    env_width,
                    has_after_env,
                    signed_out,
                    p,
                );
            }
            if access_width > 0 && (row.access.is_some() || !notes.is_empty()) {
                line.push_str("  ");
                push_access_cell(
                    &mut line,
                    row.access,
                    access_width,
                    !notes.is_empty(),
                    signed_out,
                    p,
                );
            }
            if !notes.is_empty() {
                line.push_str(&format!("  {}{notes}{}", p.muted(), p.reset()));
            }
            let _ = writeln!(out, "{line}");
        }
        return (out, guessed);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockKind {
        Singleton,
        Collapsed,
        Expanded,
    }

    let chunks: Vec<&[InteractiveListRow<'_>]> = rows
        .chunk_by(|a, b| a.integration == b.integration)
        .collect();
    let kind_of = |group: &[InteractiveListRow<'_>]| {
        if group.len() == 1 {
            BlockKind::Singleton
        } else if !has_query && !expand && group[0].state == SignInState::SignedOut {
            BlockKind::Collapsed
        } else {
            BlockKind::Expanded
        }
    };

    let mut prev_kind: Option<BlockKind> = None;
    let mut i = 0;
    while i < chunks.len() {
        let cur_kind = kind_of(chunks[i]);
        if let Some(prev) = prev_kind
            && (prev == BlockKind::Expanded || cur_kind == BlockKind::Expanded || prev != cur_kind)
        {
            out.push('\n');
        }

        match cur_kind {
            BlockKind::Singleton => {
                // Collect consecutive single-profile integrations so their columns align.
                let start = i;
                while i < chunks.len() && kind_of(chunks[i]) == BlockKind::Singleton {
                    i += 1;
                }
                let singletons: Vec<&InteractiveListRow<'_>> =
                    chunks[start..i].iter().map(|c| &c[0]).collect();
                let id_width = singletons
                    .iter()
                    .map(|r| ui::width(r.id))
                    .max()
                    .unwrap_or(0);
                let env_width = singletons.iter().map(|r| r.env_width()).max().unwrap_or(0);
                let access_width = singletons
                    .iter()
                    .map(|r| r.access_width())
                    .max()
                    .unwrap_or(0);
                for row in singletons {
                    guessed |= row.has_guess();
                    let (dot, dot_color) = p.dot(row.state.tone());
                    let signed_out = row.state == SignInState::SignedOut;
                    let has_tail = !row.provider.is_empty()
                        || row.state != SignInState::SignedIn
                        || !row.extra.is_empty();
                    let has_after_id = row.env.is_some() || row.access.is_some() || has_tail;
                    let mut line = format!("{dot_color}{dot}{} ", p.reset());
                    let id_text = if has_after_id {
                        ui::pad(row.id, id_width)
                    } else {
                        row.id.to_string()
                    };
                    if signed_out {
                        line.push_str(&format!("{}{id_text}{}", p.muted(), p.reset()));
                    } else {
                        line.push_str(&id_text);
                    }
                    if env_width > 0 && has_after_id {
                        line.push_str("  ");
                        let has_after_env = row.access.is_some() || has_tail;
                        push_env_cell(
                            &mut line,
                            row.env.as_ref(),
                            env_width,
                            has_after_env,
                            signed_out,
                            p,
                        );
                    }
                    if access_width > 0 && (row.access.is_some() || has_tail) {
                        line.push_str("  ");
                        push_access_cell(
                            &mut line,
                            row.access,
                            access_width,
                            has_tail,
                            signed_out,
                            p,
                        );
                    }
                    if !row.provider.is_empty() {
                        let tint = p.tint(row.tint);
                        line.push_str(&format!("  {tint}{}{}", row.provider, p.reset()));
                    }
                    if row.state != SignInState::SignedIn {
                        line.push_str(&format!(
                            "  {}— {}{}",
                            p.muted(),
                            row.state.describe(),
                            p.reset()
                        ));
                    }
                    if !row.extra.is_empty() {
                        line.push_str(&format!("  {}{}{}", p.muted(), row.extra, p.reset()));
                    }
                    let _ = writeln!(out, "{line}");
                }
            }
            BlockKind::Collapsed => {
                let group = chunks[i];
                i += 1;
                let first = &group[0];
                let (dot, dot_color) = p.dot(first.state.tone());
                let count = crate::profiles_count(group.len());
                if first.provider.is_empty() {
                    let _ = writeln!(
                        out,
                        "{dot_color}{dot}{} {}{}{}  {}— {} · {count} · fob list --expand{}",
                        p.reset(),
                        p.bold(),
                        first.integration,
                        p.reset(),
                        p.muted(),
                        first.state.describe(),
                        p.reset(),
                    );
                } else {
                    let tint = p.tint(first.tint);
                    let _ = writeln!(
                        out,
                        "{dot_color}{dot}{} {}{}{}  {tint}{}{}  {}— {} · {count} · fob list --expand{}",
                        p.reset(),
                        p.bold(),
                        first.integration,
                        p.reset(),
                        first.provider,
                        p.reset(),
                        p.muted(),
                        first.state.describe(),
                        p.reset(),
                    );
                }
            }
            BlockKind::Expanded => {
                let group = chunks[i];
                i += 1;
                let first = &group[0];
                let (dot, dot_color) = p.dot(first.state.tone());
                let state_suffix = if first.state == SignInState::SignedIn {
                    String::new()
                } else {
                    format!("  {}— {}{}", p.muted(), first.state.describe(), p.reset())
                };
                if first.provider.is_empty() {
                    let _ = writeln!(
                        out,
                        "{dot_color}{dot}{} {}{}{}{state_suffix}",
                        p.reset(),
                        p.bold(),
                        first.integration,
                        p.reset(),
                    );
                } else {
                    let tint = p.tint(first.tint);
                    let _ = writeln!(
                        out,
                        "{dot_color}{dot}{} {}{}{}  {tint}{}{}{state_suffix}",
                        p.reset(),
                        p.bold(),
                        first.integration,
                        p.reset(),
                        first.provider,
                        p.reset(),
                    );
                }
                let id_width = group.iter().map(|r| ui::width(r.id)).max().unwrap_or(0);
                let env_width = group
                    .iter()
                    .map(InteractiveListRow::env_width)
                    .max()
                    .unwrap_or(0);
                let access_width = group
                    .iter()
                    .map(InteractiveListRow::access_width)
                    .max()
                    .unwrap_or(0);
                let signed_out = first.state == SignInState::SignedOut;
                for row in group {
                    guessed |= row.has_guess();
                    let has_after_id =
                        row.env.is_some() || row.access.is_some() || !row.extra.is_empty();
                    let mut line = String::from("  ");
                    let id_text = if has_after_id {
                        ui::pad(row.id, id_width)
                    } else {
                        row.id.to_string()
                    };
                    if signed_out {
                        line.push_str(&format!("{}{id_text}{}", p.muted(), p.reset()));
                    } else {
                        line.push_str(&id_text);
                    }
                    if env_width > 0 && has_after_id {
                        line.push_str("  ");
                        let has_after_env = row.access.is_some() || !row.extra.is_empty();
                        push_env_cell(
                            &mut line,
                            row.env.as_ref(),
                            env_width,
                            has_after_env,
                            signed_out,
                            p,
                        );
                    }
                    if access_width > 0 && (row.access.is_some() || !row.extra.is_empty()) {
                        line.push_str("  ");
                        push_access_cell(
                            &mut line,
                            row.access,
                            access_width,
                            !row.extra.is_empty(),
                            signed_out,
                            p,
                        );
                    }
                    if !row.extra.is_empty() {
                        line.push_str(&format!("  {}{}{}", p.muted(), row.extra, p.reset()));
                    }
                    let _ = writeln!(out, "{line}");
                }
            }
        }
        prev_kind = Some(cur_kind);
    }

    (out, guessed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_cells_share_columns() {
        let rows = |rows: &[&[&str]]| {
            aligned(
                rows.iter()
                    .map(|row| row.iter().map(|cell| cell.to_string()).collect())
                    .collect(),
            )
        };
        assert_eq!(
            rows(&[
                &["mine", "management", "AdministratorAccess"],
                &["acme-media", "am-dev", "acme-media-pe"],
                &["tok", "prod"],
            ]),
            [
                "mine        management  AdministratorAccess",
                "acme-media  am-dev      acme-media-pe",
                "tok         prod",
            ]
        );
        assert_eq!(
            rows(&[&["111111111111", "", "admin"], &["", "", "read"]]),
            ["111111111111  admin", "              read"]
        );
        assert!(aligned(Vec::new()).is_empty());
        // Columns line up by what a terminal shows: wide account names and
        // combining marks, and an id longer than the others.
        assert_eq!(
            rows(&[
                &["日本-prod", "admin"],
                &["cafe\u{301}", "read"],
                &["a-very-long-integration/account/RoleName", "x"],
            ]),
            [
                "日本-prod                                 admin",
                "cafe\u{301}                                      read",
                "a-very-long-integration/account/RoleName  x",
            ]
        );
    }

    fn failures(errors: Vec<(&str, anyhow::Error)>) -> Report {
        let mut report = Report::default();
        for (name, error) in errors {
            report.fails(name, error);
        }
        report
    }

    /// Values named like the fixed keys never replace them.
    #[test]
    fn reserved_keys_keep_their_meaning() {
        let clash = || -> anyhow::Error {
            let mut error = Coded::new(Code::VaultLocked, "locked");
            for key in ["code", "message", "ok", "detail", "failures", "stage"] {
                error = error.with(key, "clash");
            }
            error.with("integration", "clash").into()
        };
        let hints = crate::LoginHints::default();
        let row = Failure {
            integration: "a".into(),
            found: true,
            error: clash(),
        }
        .to_json(&hints);
        assert_eq!(row["code"], "vault_locked");
        assert_eq!(row["message"], "locked");
        assert_eq!(row["integration"], "a");
        assert_eq!(row["stage"], "save");

        let report = failures(vec![("a", clash()), ("b", clash())]);
        let error = crate::error_json(&report.result(&hints).unwrap_err(), &hints);
        assert_eq!(error["code"], "vault_locked");
        assert_eq!(error["message"], "2 of 2 integrations did not sync");
        assert_eq!(error["failures"].as_array().unwrap().len(), 2);
        assert_eq!(error["failures"][1]["integration"], "b");
    }

    #[test]
    fn several_failures_keep_the_code_and_values_they_share() {
        let hints = crate::LoginHints::default();
        let login = |name: &str| (Error::needs_login(name, "ended")).into();
        let locked = || {
            Coded::new(Code::VaultLocked, "locked")
                .with("vault", "/v")
                .into()
        };
        let classified =
            |errors| crate::classify(&failures(errors).result(&hints).unwrap_err(), &hints);

        let (code, details) = classified(vec![("a", login("a")), ("b", login("b"))]);
        assert_eq!(code, Code::LoginRequired);
        assert!(!details.contains_key("integration") && !details.contains_key("run"));
        assert_eq!(details["failures"][1]["integration"], "b");
        assert_eq!(details["failures"][1]["run"], "fob login b");
        assert_eq!(details["failures"][1]["stage"], "discover");

        let (code, details) = classified(vec![("a", locked()), ("b", locked())]);
        assert_eq!(code, Code::VaultLocked);
        assert_eq!(details["vault"], "/v");

        let (code, details) = classified(vec![("a", locked()), ("b", login("b"))]);
        assert_eq!(code, Code::Other);
        assert!(!details.contains_key("vault"));
        assert_eq!(details["failures"][0]["code"], "vault_locked");
    }

    #[test]
    fn leaving_a_sign_in_ends_the_sync_as_cancelled() {
        let hints = crate::LoginHints::default();
        let login = || Error::needs_login("a", "ended").into();
        let report = failures(vec![("a", login()), ("b", ui::Cancelled.into())]);
        assert!(report.result(&hints).unwrap_err().is::<ui::Cancelled>());
    }

    /// Filtering by `--account` reads zero sign-in entries for filtered-out
    /// integrations and at most one per retained integration, while keeping
    /// the full active view for account resolution, chained sources and
    /// least-access-first ordering.
    #[test]
    fn list_account_filters_before_reading_sign_in_state() {
        use std::any::Any;
        use std::sync::{Arc, Mutex};

        use keyring_core::api::{CredentialApi, CredentialStoreApi};
        use keyring_core::{Credential, CredentialStore, Entry, Result as KeyringResult};

        #[derive(Debug)]
        struct CountingStore {
            inner: Arc<keyring_core::mock::Store>,
            reads: Arc<Mutex<BTreeMap<String, usize>>>,
        }

        #[derive(Debug)]
        struct CountingCred {
            inner: Entry,
            user: String,
            reads: Arc<Mutex<BTreeMap<String, usize>>>,
        }

        impl CredentialApi for CountingCred {
            fn set_secret(&self, secret: &[u8]) -> KeyringResult<()> {
                self.inner.set_secret(secret)
            }

            fn get_secret(&self) -> KeyringResult<Vec<u8>> {
                *self
                    .reads
                    .lock()
                    .unwrap()
                    .entry(self.user.clone())
                    .or_default() += 1;
                self.inner.get_secret()
            }

            fn delete_credential(&self) -> KeyringResult<()> {
                self.inner.delete_credential()
            }

            fn get_credential(&self) -> KeyringResult<Option<Arc<Credential>>> {
                Ok(None)
            }

            fn get_specifiers(&self) -> Option<(String, String)> {
                self.inner.get_specifiers()
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        impl CredentialStoreApi for CountingStore {
            fn vendor(&self) -> String {
                "counting mock".to_string()
            }

            fn id(&self) -> String {
                self.inner.id()
            }

            fn build(
                &self,
                service: &str,
                user: &str,
                modifiers: Option<&HashMap<&str, &str>>,
            ) -> KeyringResult<Entry> {
                let inner = self.inner.build(service, user, modifiers)?;
                Ok(Entry::new_with_credential(Arc::new(CountingCred {
                    inner,
                    user: user.to_string(),
                    reads: self.reads.clone(),
                })))
            }

            fn as_any(&self) -> &dyn Any {
                self
            }

            fn persistence(&self) -> keyring_core::api::CredentialPersistence {
                self.inner.persistence()
            }
        }

        let inner = keyring_core::mock::Store::new().unwrap();
        let reads = Arc::new(Mutex::new(BTreeMap::new()));
        let store: Arc<CredentialStore> = Arc::new(CountingStore {
            inner,
            reads: reads.clone(),
        });
        let cx = omnifob_core::Context::builder()
            .keychain(omnifob_core::store::Keychain::Custom {
                name: "counting".into(),
                store,
            })
            .build();
        let _guard = cx.enter();

        // Store a valid SSO sign-in for `acme` so we can also check sorting
        // without `--account`.
        omnifob_core::store::set(
            "aws-sso/acme/token",
            &serde_json::json!({
                "access_token": "tok",
                "expires_at": "2100-01-01T00:00:00Z",
                "refresh_token": null,
                "client_id": "client-1",
                "client_secret": "client-secret-1",
                "client_expires_at": "2100-01-01T00:00:00Z",
                "start_url": "https://acme.awsapps.com/start",
                "region": "eu-west-1",
            }),
        )
        .unwrap();

        let mut cfg = String::from(
            r#"[integrations.acme]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-west-1"

[integrations.acme.chained.deploy]
via_account_id = "999999999999"
via_role = "Jump"
role_name = "Deploy"
accounts = ["111111111111"]
"#,
        );
        for i in 1..=20 {
            cfg.push_str(&format!(
                "\n[integrations.tok{i:02}]\ntype = \"token\"\npreset = \"hetzner\"\n"
            ));
        }
        let config = omnifob_core::Config::parse(&cfg).unwrap();

        let mut cache = ProfileCache::default();
        cache.integrations.insert(
            "acme".into(),
            SyncedProfiles::now(vec![
                Profile::new(
                    "acme",
                    "prod",
                    "AdministratorAccess",
                    Target::Aws {
                        account_id: "111111111111".into(),
                        account_name: "prod".into(),
                        role_name: "AdministratorAccess".into(),
                    },
                ),
                Profile::new(
                    "acme",
                    "prod",
                    "ReadOnlyAccess",
                    Target::Aws {
                        account_id: "111111111111".into(),
                        account_name: "prod".into(),
                        role_name: "ReadOnlyAccess".into(),
                    },
                ),
                Profile::new(
                    "acme",
                    "prod",
                    "deploy",
                    Target::AwsChained {
                        label: "deploy".into(),
                        account_id: "111111111111".into(),
                    },
                ),
                Profile::new(
                    "acme",
                    "hub",
                    "Jump",
                    Target::Aws {
                        account_id: "999999999999".into(),
                        account_name: "hub".into(),
                        role_name: "Jump".into(),
                    },
                ),
            ]),
        );
        for i in 1..=20 {
            let name = format!("tok{i:02}");
            cache.integrations.insert(
                name.clone(),
                SyncedProfiles::now(vec![Profile::new(
                    &name,
                    "default",
                    "token",
                    Target::Token {},
                )]),
            );
        }

        let app = App {
            config,
            stored: cache.clone(),
            cache,
            command: "list",
        };

        let clear_reads = || reads.lock().unwrap().clear();
        let snapshot_reads = || reads.lock().unwrap().clone();

        // 1. `list --account 111111111111` (JSON/terminal): zero lookups for
        //    all 20 filtered token integrations, at most 1 lookup for `acme`,
        //    least-access-first order, and chained `via` still resolves from
        //    the unfiltered account 999999999999.
        clear_reads();
        let (profiles, sign_ins) = app.list_profiles(None, Some("111111111111"), true).unwrap();
        let ids: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "acme/prod/ReadOnlyAccess",
                "acme/prod/deploy",
                "acme/prod/AdministratorAccess",
            ]
        );
        assert_eq!(sign_ins.get("acme"), Some(&SignInState::SignedIn));
        assert_eq!(sign_ins.len(), 1);
        assert_eq!(
            app.via_profile(profiles[1]).as_deref(),
            Some("acme/hub/Jump")
        );
        let counts = snapshot_reads();
        assert_eq!(counts.get("aws-sso/acme/token"), Some(&1), "{counts:?}");
        assert!(
            counts.keys().all(|k| !k.starts_with("token/tok")),
            "filtered token integrations must not be read: {counts:?}"
        );

        // 2. Account resolved by profile query + fuzzy query keeps zero reads
        //    for filtered integrations.
        clear_reads();
        let (profiles, _) = app
            .list_profiles(
                Some("ReadOnly"),
                Some("acme/prod/AdministratorAccess"),
                true,
            )
            .unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, "acme/prod/ReadOnlyAccess");
        let counts = snapshot_reads();
        assert_eq!(counts.get("aws-sso/acme/token"), Some(&1), "{counts:?}");
        assert_eq!(counts.len(), 1, "{counts:?}");

        // 3. Plain piped output (`need_sign_in = false`) with `--account` makes
        //    zero sign-in reads.
        clear_reads();
        let (profiles, sign_ins) = app
            .list_profiles(None, Some("111111111111"), false)
            .unwrap();
        assert_eq!(profiles.len(), 3);
        assert!(sign_ins.is_empty());
        assert!(snapshot_reads().is_empty());

        // 4. Unknown account fails with zero sign-in reads.
        clear_reads();
        assert!(app.list_profiles(None, Some("000000000000"), true).is_err());
        assert!(snapshot_reads().is_empty());

        // 5. Unfiltered `list` reads each integration once and puts signed-in
        //    integrations first.
        clear_reads();
        let (profiles, _) = app.list_profiles(None, None, true).unwrap();
        assert_eq!(profiles.len(), 24);
        assert!(profiles[..4].iter().all(|p| p.integration == "acme"));
        let counts = snapshot_reads();
        assert_eq!(counts.get("aws-sso/acme/token"), Some(&1));
        for i in 1..=20 {
            assert_eq!(
                counts.get(&format!("token/tok{i:02}/secrets")),
                Some(&1),
                "tok{i:02}: {counts:?}"
            );
        }
    }

    #[test]
    fn format_list_interactive_handles_singletons_collapse_expand_account_and_orphan_guesses() {
        let plain = ui::Palette {
            styled: false,
            truecolor: false,
        };
        let row = |integration: &'static str,
                   provider: &str,
                   state: SignInState,
                   id: &'static str,
                   env: Option<(&str, bool)>,
                   access: Option<(Access, bool)>,
                   extra: &str| InteractiveListRow {
            integration,
            provider: provider.to_string(),
            tint: None,
            state,
            id,
            env: env.map(|(s, g)| (s.to_string(), g)),
            access,
            extra: extra.to_string(),
        };

        let fixture = vec![
            row(
                "crates-io",
                "Token · crates.io",
                SignInState::SignedIn,
                "crates-io/default/crates-io",
                None,
                None,
                "",
            ),
            row(
                "gh-one",
                "GitHub · user-a",
                SignInState::SignedIn,
                "gh-one/user-a/github",
                None,
                None,
                "",
            ),
            row(
                "work",
                "AWS IAM Identity Center",
                SignInState::NeedsCheck,
                "work/management/AdministratorAccess",
                None,
                Some((Access::Admin, true)),
                "",
            ),
            row(
                "work",
                "AWS IAM Identity Center",
                SignInState::NeedsCheck,
                "work/test/AdministratorAccess",
                Some(("test", true)),
                Some((Access::Admin, true)),
                "",
            ),
            row(
                "cf",
                "Cloudflare",
                SignInState::SignedOut,
                "cf/acct1/dns-edit",
                None,
                Some((Access::Write, false)),
                "",
            ),
            row(
                "cf",
                "Cloudflare",
                SignInState::SignedOut,
                "cf/acct1/read",
                None,
                Some((Access::Read, false)),
                "",
            ),
        ];

        // Bare unfiltered listing: aligned singletons, expanded `!` group, collapsed `cf` summary.
        let (bare, guessed) = format_list_interactive(&fixture, false, false, false, plain);
        assert!(guessed);
        assert_eq!(
            bare,
            "\
● crates-io/default/crates-io  Token · crates.io
● gh-one/user-a/github         GitHub · user-a

! work  AWS IAM Identity Center  — sign-in may have ended
  work/management/AdministratorAccess         admin?
  work/test/AdministratorAccess        test?  admin?

○ cf  Cloudflare  — signed out · 2 profiles · fob list --expand
"
        );

        // `--expand` expands the signed-out Cloudflare group with per-group column alignment.
        let (expanded, guessed) = format_list_interactive(&fixture, false, false, true, plain);
        assert!(guessed);
        assert!(
            expanded.contains(
                "\n○ cf  Cloudflare  — signed out\n  cf/acct1/dns-edit  write\n  cf/acct1/read      read\n"
            ),
            "{expanded}"
        );

        // Filtered query expands signed-out groups without `--expand`.
        let (filtered, guessed) = format_list_interactive(&fixture[4..], false, true, false, plain);
        assert!(!guessed);
        assert_eq!(
            filtered,
            "\
○ cf  Cloudflare  — signed out
  cf/acct1/dns-edit  write
  cf/acct1/read      read
"
        );

        // Guesses only inside a collapsed signed-out group produce no orphan guess note.
        let collapsed_guesses = vec![
            row(
                "cf",
                "Cloudflare",
                SignInState::SignedOut,
                "cf/prod/admin",
                Some(("prod", true)),
                Some((Access::Admin, true)),
                "",
            ),
            row(
                "cf",
                "Cloudflare",
                SignInState::SignedOut,
                "cf/dev/admin",
                Some(("dev", true)),
                Some((Access::Admin, true)),
                "",
            ),
        ];
        let (collapsed, guessed) =
            format_list_interactive(&collapsed_guesses, false, false, false, plain);
        assert!(!guessed, "{collapsed}");
        assert_eq!(
            collapsed,
            "○ cf  Cloudflare  — signed out · 2 profiles · fob list --expand\n"
        );
        let (_, expanded_guessed) =
            format_list_interactive(&collapsed_guesses, false, false, true, plain);
        assert!(expanded_guessed);

        // Signed-out singleton stays a literal copyable ID (never collapsed).
        let (singleton_out, _) =
            format_list_interactive(&collapsed_guesses[..1], false, false, false, plain);
        assert_eq!(
            singleton_out,
            "○ cf/prod/admin  prod?  admin?  Cloudflare  — signed out\n"
        );

        // `--account` renders one flat table in existing access order without regrouping.
        let account_rows = vec![
            row(
                "cf",
                "Cloudflare",
                SignInState::SignedOut,
                "cf/acct1/read",
                None,
                Some((Access::Read, false)),
                "",
            ),
            row(
                "work",
                "AWS IAM Identity Center",
                SignInState::NeedsCheck,
                "work/acct1/Admin",
                None,
                Some((Access::Admin, true)),
                "via work/hub/Admin",
            ),
        ];
        let (by_acct, guessed) = format_list_interactive(&account_rows, true, false, false, plain);
        assert!(guessed);
        assert_eq!(
            by_acct,
            "\
○ cf/acct1/read     read    signed out
! work/acct1/Admin  admin?  via work/hub/Admin, sign-in may have ended
"
        );
    }
}
