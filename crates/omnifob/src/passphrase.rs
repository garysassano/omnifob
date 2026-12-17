//! The vault's passphrase from `OMNIFOB_VAULT_PASSPHRASE`, taken out of
//! fob's environment as it starts.
//!
//! It opens every stored secret, and no program fob runs needs it: not a
//! command under `fob exec`, a credential helper, git or gh, nor a browser,
//! a clipboard tool or the system's opener, some of which are started by
//! libraries that pass the whole environment on. With the variable gone
//! from this process, none of them can inherit it.

use std::sync::OnceLock;

use omnifob_core::context::VAULT_PASSPHRASE_VAR;

static PASSPHRASE: OnceLock<Option<String>> = OnceLock::new();

/// Moves the passphrase out of the environment.
///
/// # Safety
///
/// Called from `main` before any thread exists, as the environment must not
/// change while another thread may read it.
pub(crate) unsafe fn take() {
    let _ = PASSPHRASE.set(std::env::var(VAULT_PASSPHRASE_VAR).ok());
    // SAFETY: passed on to the caller.
    unsafe { std::env::remove_var(VAULT_PASSPHRASE_VAR) };
}

/// The passphrase fob was started with.
pub(crate) fn get() -> Option<&'static str> {
    PASSPHRASE.get()?.as_deref()
}

/// Gives `command` the passphrase back: only for fob itself, renewing
/// credentials in the background, where nobody can be asked for it.
pub(crate) fn pass_to_fob(command: &mut std::process::Command) {
    if let Some(passphrase) = get() {
        command.env(VAULT_PASSPHRASE_VAR, passphrase);
    }
}
