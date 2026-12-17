//! Background renewal: `fob renew`, which fob starts detached when cached
//! credentials near their end.

use std::time::Duration;

use omnifob_core::{Profile, providers, store};

use crate::App;

impl App {
    /// Replaces a profile's cached credentials if that is still due, unless
    /// another renewal of the same profile is already running. Never prompts.
    pub(crate) async fn renew(&self, id: &str) -> anyhow::Result<()> {
        let Some(profile) = self.cache.all().find(|p| p.id == id).cloned() else {
            return Ok(());
        };
        // Taken at once or not at all: a renewal already running will do.
        // The OS lets go of it when this process ends, however it ends.
        let Some(_lock) = store::try_lock(&format!("renew-{id}"), Duration::ZERO).await? else {
            return Ok(());
        };
        providers::renew(&self.config, &profile).await?;
        Ok(())
    }
}

/// Starts `fob renew <profile>` detached from the terminal, so the next
/// command finds fresh credentials instead of waiting for them.
pub(crate) fn spawn_renewal(profile: &Profile) {
    let profile_id = profile.id.as_str();
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["renew", profile_id])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    crate::passphrase::pass_to_fob(&mut cmd);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own process group: Ctrl-C in the terminal does not reach it.
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(DETACHED_PROCESS);
    }
    match cmd.spawn() {
        Ok(_) => tracing::debug!("renewing {profile_id} in the background"),
        Err(e) => tracing::debug!("could not start a background renewal: {e}"),
    }
}
