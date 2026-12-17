//! `fob rename`: renaming an integration, keeping its sign-in and profiles.

use omnifob_core::Config;
use omnifob_core::history::{self, History};
use omnifob_core::profile::ProfileCache;
use omnifob_core::providers::{self, SignInRename};

use crate::files::{FileEdit, aws_config_file};
use crate::{App, profiles_file};

impl App {
    /// The config decides which name counts. So the sign-in is copied to the
    /// new name first and deleted under the old one last: stopped anywhere,
    /// this leaves an integration that is signed in, and running it again
    /// finishes it.
    pub(crate) async fn rename(&mut self, old: &str, new: &str) -> anyhow::Result<()> {
        let edit = FileEdit::config()?;
        let path = edit.path().to_path_buf();
        let config = Config::parse(edit.text())?;
        let stopped = match (config.integrations.get(old), config.integrations.get(new)) {
            (None, Some(renamed)) => SignInRename::resume(old, new, renamed).await?,
            _ => None,
        };
        let (sign_in, references) = match stopped {
            Some(sign_in) => (sign_in, Vec::new()),
            None => {
                let renamed = omnifob_core::config::rename_integration(edit.text(), old, new)?;
                let sign_in = SignInRename::begin(old, new, config.integration(old)?).await?;
                if let Err(e) = edit.save_config(&renamed.text) {
                    return Err(match sign_in.undo() {
                        Ok(()) => e,
                        Err(left) => e.context(format!(
                            "a copy of the sign-in is left under '{new}' ({left:#}); renaming again replaces it"
                        )),
                    });
                }
                (sign_in, renamed.references)
            }
        };
        let moved = sign_in.moved();
        if let Err(e) = sign_in.finish() {
            tracing::warn!(
                run = format!("fob rename {old} {new}"),
                "what was stored under '{old}' could not all be deleted: {e:#}"
            );
        }
        if let Some(synced) = self.stored.integrations.get(old) {
            providers::forget_credentials(&synced.profiles);
        }
        // A sync finds the profiles again, and nothing needs the history.
        let update = profiles_file().and_then(|file| {
            ProfileCache::update(&file, |cache| cache.rename_integration(old, new))
        });
        if let Err(e) = update {
            tracing::warn!(run = "fob sync", "could not rename the profiles: {e:#}");
        }
        let update = history::file().and_then(|file| History::rename(&file, old, new));
        if let Err(e) = update {
            tracing::debug!("could not rename the usage history: {e:#}");
        }

        let kept = if moved {
            "kept the sign-in"
        } else {
            "no sign-in to keep"
        };
        eprintln!("fob: renamed '{old}' to '{new}' ({kept}); profiles are now {new}/...");
        let aws_config = aws_config_file(None)
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok());
        if aws_config.is_some_and(|t| t.contains(&format!(" creds {old}/"))) {
            eprintln!(
                "fob: ~/.aws/config still has profiles for '{old}'; run `fob export aws-config --write` to update them"
            );
        }
        if !references.is_empty() {
            eprintln!(
                "fob: renamed '{old}/...' references in {}: {}",
                path.display(),
                references.join(", ")
            );
        }
        Ok(())
    }
}
