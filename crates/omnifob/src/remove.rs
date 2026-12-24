//! `fob remove` / `fob rm`: signs out of an integration and removes its
//! configuration, discovered profiles, usage history and cached credentials.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use dialoguer::console::Term;
use omnifob_core::Config;
use omnifob_core::history::{self, History};
use omnifob_core::profile::ProfileCache;
use omnifob_core::{files, store};

use crate::files::{FileEdit, warn_of_exported};
use crate::ui::Palette;
use crate::{App, interactive, login_ui, profiles_file, ui};

/// Result of removing an integration table from `config.toml`.
#[derive(Debug)]
struct RemovedConfig {
    text: String,
    references: Vec<String>,
}

/// Removes `[integrations.<name>]` (and any nested sub-tables) from `text`,
/// preserving surrounding comments and layout, and reports the rules elsewhere
/// in the config that are now for no integration.
fn remove_integration(text: &str, name: &str) -> anyhow::Result<RemovedConfig> {
    let mut doc: toml_edit::DocumentMut = text.parse().context("parsing the config")?;
    let integrations = doc
        .get_mut("integrations")
        .and_then(|i| i.as_table_like_mut())
        .context("the config has no [integrations] table")?;
    if !integrations.contains_key(name) {
        bail!("no integration named '{name}'");
    }
    integrations.remove(name);
    let text = doc.to_string();
    let config = Config::parse(&text).context("the updated config is not valid")?;
    let references = config
        .unmatched_patterns()
        .into_iter()
        .map(|(place, pattern)| format!("{place}: {pattern}"))
        .collect();
    Ok(RemovedConfig { text, references })
}

/// Drops usage history entries belonging to `name`.
fn remove_history(path: &Path, name: &str) -> anyhow::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let Some(_lock) = store::try_lock_blocking("history", Duration::from_secs(1))? else {
        bail!("another command is writing it");
    };
    let mut history = History::load(path);
    let prefix = format!("{name}/");
    let before = history.used.len();
    history.used.retain(|id, _| !id.starts_with(&prefix));
    if history.used.len() != before {
        files::write_private(path, serde_json::to_string(&history)?)?;
    }
    Ok(())
}

fn confirm_removal(name: &str) -> anyhow::Result<bool> {
    let p = Palette::detect();
    eprintln!();
    eprintln!("  Remove integration {}{name}{}?", p.bold(), p.reset());
    eprintln!(
        "  {}This will sign you out and remove its configuration,{}",
        p.muted(),
        p.reset()
    );
    eprintln!(
        "  {}discovered profiles and cached credentials.{}",
        p.muted(),
        p.reset()
    );
    eprintln!();
    let result = dialoguer::Confirm::new()
        .with_prompt("  Confirm removal?")
        .default(false)
        .interact_on(&Term::stderr());
    eprintln!();
    match result {
        Ok(confirmed) => Ok(confirmed),
        Err(dialoguer::Error::IO(e)) if e.kind() == ErrorKind::Interrupted => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl App {
    /// Signs out of `name` and removes its configuration, discovered profiles,
    /// usage history and cached credentials. Preserves the configuration and
    /// sign-in when remote revocation fails so the user can retry.
    pub(crate) async fn remove(&mut self, name: &str, yes: bool) -> anyhow::Result<()> {
        let confirmed = self.config.integration(name)?.clone();

        if !yes {
            if !interactive() {
                bail!("pass --yes to remove '{name}' without a confirmation prompt");
            }
            if !confirm_removal(name)? {
                return Err(ui::cancelled("Removal cancelled."));
            }
        }

        // Only now, so no other edit waits for the answer. The name may stand
        // for something else since, which nobody agreed to remove.
        let edit = FileEdit::config()?;
        let path = edit.path().to_path_buf();
        if Config::parse(edit.text())?.integrations.get(name) != Some(&confirmed) {
            bail!(
                "'{name}' changed in {} meanwhile; nothing was removed, so run this again",
                path.display()
            );
        }
        let removed = remove_integration(edit.text(), name)?;

        let outcome = self.sign_out_strict(name).await?;
        if !outcome.remote_failures.is_empty() {
            bail!(
                "kept '{name}' in {} because remote revocation did not finish; \
                 retry `fob remove {name}` once the issue is resolved",
                path.display()
            );
        }
        outcome.print(name);

        self.config = edit
            .save_config(&removed.text)
            .with_context(|| format!("'{name}' is signed out but still configured"))?;

        let update = profiles_file().and_then(|file| {
            ProfileCache::update(&file, |cache| {
                cache.integrations.remove(name);
            })
        });
        if let Err(e) = update {
            tracing::warn!(run = "fob sync", "could not remove the profiles: {e:#}");
        }
        if let Err(e) = history::file().and_then(|file| remove_history(&file, name)) {
            tracing::debug!("could not prune usage history for '{name}': {e:#}");
        }

        login_ui::print_removed(name, &path);

        warn_of_exported(name);
        if !removed.references.is_empty() {
            eprintln!(
                "fob: '{}' still has rules for no configured integration; delete them, or `fob config check` fails:\n  {}",
                path.display(),
                removed.references.join("\n  ")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_integration_drops_table_and_subtables_preserving_neighbors() {
        let input = "\
# Keep gary comment
[integrations.gary]
type = \"gcp\"

# ITV portal
[integrations.itvstudios]
type = \"aws-sso\"
start_url = \"https://itvstudios.awsapps.com/start\"
sso_region = \"eu-west-1\"

# Chained role comment
[integrations.itvstudios.chained.root]
via_role = \"PowerUserAccess\"
accounts = [\"111111111111\"]

# Keep cf comment
[integrations.cf]
type = \"cloudflare\"
sign_in = \"token\"
";
        let removed = remove_integration(input, "itvstudios").unwrap();
        assert!(!removed.text.contains("itvstudios"), "{}", removed.text);
        assert!(
            removed.text.contains("# Keep gary comment"),
            "{}",
            removed.text
        );
        assert!(
            removed.text.contains("[integrations.gary]"),
            "{}",
            removed.text
        );
        assert!(
            removed.text.contains("# Keep cf comment"),
            "{}",
            removed.text
        );
        assert!(
            removed.text.contains("[integrations.cf]"),
            "{}",
            removed.text
        );
        assert!(removed.references.is_empty());

        let parsed = Config::parse(&removed.text).unwrap();
        assert!(parsed.integrations.contains_key("gary"));
        assert!(parsed.integrations.contains_key("cf"));
        assert!(!parsed.integrations.contains_key("itvstudios"));
    }

    #[test]
    fn remove_integration_handles_only_integration_and_reports_references() {
        let input = "\
[integrations.itv]
type = \"gcp\"

[agent]
profiles = [\"itv/*/*\"]
exclude_profiles = [\"it*/prod/*\", \"*/*/root\"]

[directories]
\"~/work\" = \"itv/dev/user\"

[[labels]]
profiles = [\"itv/dev/*\"]
env = \"dev\"
";
        let removed = remove_integration(input, "itv").unwrap();
        assert!(
            Config::parse(&removed.text)
                .unwrap()
                .integrations
                .is_empty()
        );
        assert_eq!(
            removed.references,
            [
                "[directories] '~/work': itv/dev/user",
                "[agent] profiles: itv/*/*",
                "[agent] exclude_profiles: it*/prod/*",
                "labels[0].profiles: itv/dev/*",
            ]
        );
    }

    #[test]
    fn remove_integration_errors_on_unknown_name() {
        let err = remove_integration("[integrations.gcp]\ntype = \"gcp\"\n", "missing")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no integration named 'missing'"), "{err}");
    }
}
