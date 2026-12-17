//! Secret storage in the OS keychain, through `keyring-core`.
//!
//! Every secret (SSO tokens, bootstrap tokens, cached credentials) is one
//! JSON value under the service name `omnifob`.
//!
//! On Linux the Secret Service (GNOME Keyring, KWallet) is preferred. Where it
//! is unavailable, as on WSL or headless machines, the kernel keyutils store
//! is used instead; it keeps secrets until reboot. On WSL, sessions and
//! bootstrap tokens are also written to files encrypted with Windows DPAPI
//! (see `wsl`), so they survive reboots; keyutils stays the fast cache.
//! `OMNIFOB_KEYRING` forces a store: `keychain`, `windows`, `secret-service`
//! or `keyutils`, or `encrypted-file` for files encrypted with a passphrase
//! (see [`vault`]), which survive reboots where no keychain does. For tests
//! of the command line only,
//! `test-plaintext-files:<absolute dir>` keeps secrets unencrypted in files
//! (see [`test_files`]).

use std::sync::{Arc, OnceLock};

use anyhow::{Context as _, bail};
use keyring_core::{CredentialStore, Entry, Error as KeyringError};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Context;

pub mod vault;

const SERVICE: &str = "omnifob";

/// Where a [`Context`] keeps secrets.
#[derive(Debug, Clone)]
pub enum Keychain {
    /// The platform's: the macOS keychain, the Windows Credential Manager,
    /// else the Secret Service, falling back to keyutils on Linux.
    Native,
    /// A store by the name `OMNIFOB_KEYRING` gives it: `keychain`,
    /// `windows`, `secret-service`, `keyutils`, `encrypted-file` (see
    /// [`vault`]), or, for tests of the command
    /// line only, `test-plaintext-files:<absolute dir>` ([`test_files`]).
    Named(String),
    /// In memory, for tests: never touches the real keychain, and forgets
    /// everything with the context.
    Memory,
    /// Any `keyring-core` store; `name` describes it in `fob status`.
    Custom {
        name: String,
        store: Arc<CredentialStore>,
    },
}

impl Keychain {
    /// The store `OMNIFOB_KEYRING` names, else the platform's.
    pub fn from_env() -> Self {
        match std::env::var("OMNIFOB_KEYRING") {
            Ok(name) if !name.is_empty() => Self::Named(name),
            _ => Self::Native,
        }
    }
}

/// The store a context chose.
pub(crate) struct Selected {
    name: String,
    store: Arc<CredentialStore>,
    /// Whether long-lived values are also sealed with Windows DPAPI.
    wsl: OnceLock<bool>,
}

impl Selected {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn inner(&self) -> &Arc<CredentialStore> {
        &self.store
    }

    /// Whether secrets live in this process's memory only, so no other
    /// process shares them, nor needs a lock file to guard them.
    fn in_memory(&self) -> bool {
        matches!(
            self.store.persistence(),
            keyring_core::api::CredentialPersistence::ProcessOnly
        )
    }
}

pub(crate) fn select(cx: &Context, keychain: &Keychain) -> anyhow::Result<Selected> {
    let (name, store) = match keychain {
        Keychain::Native => use_native()?,
        Keychain::Named(name) => (name.clone(), use_named_store(cx, name)?),
        Keychain::Memory => (
            "memory".to_string(),
            keyring_core::mock::Store::new()? as Arc<CredentialStore>,
        ),
        Keychain::Custom { name, store } => (name.clone(), store.clone()),
    };
    Ok(Selected {
        name,
        store,
        wsl: OnceLock::new(),
    })
}

#[cfg(target_os = "macos")]
fn use_native() -> anyhow::Result<(String, Arc<CredentialStore>)> {
    Ok(("keychain".to_string(), use_store("keychain")?))
}

#[cfg(target_os = "windows")]
fn use_native() -> anyhow::Result<(String, Arc<CredentialStore>)> {
    Ok(("windows".to_string(), use_store("windows")?))
}

#[cfg(target_os = "linux")]
fn use_native() -> anyhow::Result<(String, Arc<CredentialStore>)> {
    let keyutils = || Ok(("keyutils".to_string(), use_store("keyutils")?));
    if !session_bus_may_exist(
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            .filter(|a| !a.is_empty())
            .as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
    ) {
        tracing::debug!("no D-Bus session bus, so no Secret Service; using keyutils");
        return keyutils();
    }
    match use_store("secret-service") {
        Ok(store) => Ok(("secret-service".to_string(), store)),
        Err(e) => {
            tracing::debug!("Secret Service unavailable ({e:#}), using keyutils");
            keyutils()
        }
    }
}

/// Whether a D-Bus session bus, and so a Secret Service, may be reachable,
/// judged as zbus finds the bus: `DBUS_SESSION_BUS_ADDRESS` when set, else
/// the socket `$XDG_RUNTIME_DIR/bus`. Only a missing socket rules it out, so
/// a machine without a desktop session (WSL, a server) skips connecting to
/// a bus and probing the service. Without `XDG_RUNTIME_DIR` zbus guesses a
/// directory, so the Secret Service is still tried.
#[cfg(target_os = "linux")]
fn session_bus_may_exist(
    address: Option<&std::ffi::OsStr>,
    runtime_dir: Option<&std::ffi::OsStr>,
) -> bool {
    match (address, runtime_dir) {
        (Some(_), _) | (None, None) => true,
        (None, Some(dir)) => std::path::Path::new(dir).join("bus").exists(),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn use_native() -> anyhow::Result<(String, Arc<CredentialStore>)> {
    Ok(("secret-service".to_string(), use_store("secret-service")?))
}

/// A store `OMNIFOB_KEYRING` names, including the ones that need the
/// context: the encrypted vault (its directory and passphrase).
fn use_named_store(cx: &Context, name: &str) -> anyhow::Result<Arc<CredentialStore>> {
    if let Some(rest) = name.strip_prefix(vault::NAME) {
        let dir = vault::dir(rest, cx.state_dir())?;
        return Ok(vault::Store::new(&dir, cx.vault_unlock().clone())? as Arc<CredentialStore>);
    }
    use_store(name)
}

fn use_store(name: &str) -> anyhow::Result<Arc<CredentialStore>> {
    if let Some(rest) = name.strip_prefix(test_files::NAME) {
        let dir = test_files::dir(rest)?;
        let store = test_files::Store::new(&dir)?;
        tracing::warn!(
            "OMNIFOB_KEYRING keeps secrets UNENCRYPTED in {}; it is for tests only",
            dir.display()
        );
        return Ok(store as Arc<CredentialStore>);
    }
    Ok(match name {
        #[cfg(target_os = "macos")]
        "keychain" => apple_native_keyring_store::keychain::Store::new()? as Arc<CredentialStore>,
        #[cfg(target_os = "windows")]
        "windows" => windows_native_keyring_store::Store::new()? as Arc<CredentialStore>,
        #[cfg(all(unix, not(target_os = "macos")))]
        "secret-service" => {
            let store: Arc<CredentialStore> = zbus_secret_service_keyring_store::Store::new()?;
            // Creating the store succeeds without a running service, so probe it.
            match store.build(SERVICE, "probe", None)?.get_password() {
                Ok(_) | Err(KeyringError::NoEntry) => {}
                Err(e) => return Err(e.into()),
            }
            store
        }
        #[cfg(target_os = "linux")]
        "keyutils" => linux_keyutils_keyring_store::Store::new()? as Arc<CredentialStore>,
        other => bail!("keychain store '{other}' is not available on this platform"),
    })
}

fn entry(store: &Selected, key: &str) -> anyhow::Result<Entry> {
    store
        .store
        .build(SERVICE, key, None)
        .with_context(|| format!("opening keychain entry '{key}'"))
}

/// What reading a keychain entry found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read<T> {
    /// An entry was present and decoded.
    Present(T),
    /// Nothing is stored under the key.
    Absent,
    /// An entry is stored, but this release cannot decode it (for example,
    /// written by an older release in a shape 0.x no longer migrates).
    Unreadable,
}

/// Reads a value and distinguishes an absent key from one whose stored entry
/// this release cannot decode. An unreadable entry emits one warning per key
/// and process and is replaced on the next `fob login`.
pub fn read<T: DeserializeOwned>(key: &str) -> anyhow::Result<Read<T>> {
    let cx = Context::current();
    let store = cx.store()?;
    let json = match entry(store, key)?.get_password() {
        Ok(json) => json,
        Err(KeyringError::NoEntry) => match wsl::read(&cx, key)? {
            // Restore what survived a reboot into the fast store. The value
            // is in hand either way, so a failed restore (the keyring's
            // quota, `EDQUOT`) only costs the next command another DPAPI
            // call.
            Some(json) => {
                match put(store, key, &json) {
                    Ok(()) => {}
                    // `set` warned when it kept the value in DPAPI only.
                    Err(e) if keyutils::is_full(&e) => tracing::debug!(
                        "could not restore '{key}' from Windows DPAPI: {}",
                        keyutils::full_message()
                    ),
                    Err(e) => tracing::warn!(
                        "could not restore '{key}' from Windows DPAPI into {}: {e}",
                        store.name
                    ),
                }
                json
            }
            None => return Ok(Read::Absent),
        },
        Err(e) => return Err(e).with_context(|| format!("reading keychain entry '{key}'")),
    };
    match crate::redact::from_json(&json) {
        Ok(value) => Ok(Read::Present(value)),
        Err(e) => {
            // Once per key and process: a command may read an entry twice.
            static WARNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
            let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
            if !warned.iter().any(|k| k == key) {
                warned.push(key.to_string());
                if let Some(integration) = sign_in_integration(key) {
                    let run = format!("fob login {integration}");
                    tracing::warn!(
                        integration,
                        run = run.as_str(),
                        "ignoring keychain entry '{key}', which this omnifob cannot read ({e}); sign in again to replace it"
                    );
                } else {
                    tracing::warn!(
                        "ignoring keychain entry '{key}', which this omnifob cannot read ({e}); sign in again to replace it"
                    );
                }
            }
            Ok(Read::Unreadable)
        }
    }
}

/// Reads a value; `None` when nothing is stored under `key`, or when what is
/// stored does not decode: an entry an older release wrote in a shape this one
/// no longer reads (0.x drops such migrations) asks for that sign-in again,
/// rather than failing every command that reads it, and the next sign-in
/// replaces it.
pub fn get<T: DeserializeOwned>(key: &str) -> anyhow::Result<Option<T>> {
    Ok(match read(key)? {
        Read::Present(value) => Some(value),
        Read::Absent | Read::Unreadable => None,
    })
}

/// The integration a sign-in keychain key belongs to, when signing in again
/// with `fob login <integration>` replaces it.
fn sign_in_integration(key: &str) -> Option<&str> {
    let mut parts = key.split('/');
    let provider = parts.next()?;
    let integration = parts.next()?;
    let kind = parts.next()?;
    if parts.next().is_some() || integration.is_empty() {
        return None;
    }
    let is_sign_in = matches!(
        (provider, kind),
        ("aws-sso", "token")
            | ("aws-login", "session")
            | ("aws-iam", "key")
            | ("azure", "oauth")
            | ("gcp", "oauth")
            | ("cloudflare", "oauth" | "bootstrap")
            | ("github", "token" | "app")
            | ("token", "secrets")
    );
    is_sign_in.then_some(integration)
}

pub fn set<T: Serialize>(key: &str, value: &T) -> anyhow::Result<()> {
    let cx = Context::current();
    let json = serde_json::to_string(value)?;
    let store = cx.store()?;
    if let Err(e) = put(store, key, &json) {
        let full = keyutils::is_full(&e);
        if !(full && wsl::enabled(&cx) && wsl::persisted(key)) {
            let e = anyhow::Error::from(e).context(format!("writing keychain entry '{key}'"));
            return Err(if full {
                e.context(keyutils::full_message())
            } else {
                e
            });
        }
        // On WSL the value is also sealed with DPAPI, which `read` falls
        // back to; an older value left in keyutils would shadow it.
        let _ = entry(store, key)?.delete_credential();
        tracing::warn!(
            "{}; '{key}' is kept only in Windows DPAPI, which is slower to read",
            keyutils::full_message()
        );
    }
    wsl::write(&cx, key, &json)
}

/// Writes a value to the store. When keyutils is full (its per-user quota
/// is small), expired cached credentials make room and the write is tried
/// again.
fn put(store: &Selected, key: &str, json: &str) -> keyring_core::Result<()> {
    let entry = store.store.build(SERVICE, key, None)?;
    match entry.set_password(json) {
        Err(e) if keyutils::is_full(&e) && keyutils::evict_cached_credentials(key) > 0 => {
            // The kernel's key garbage collector returns the quota of
            // invalidated keys a moment later, not at once.
            let mut result = entry.set_password(json);
            for _ in 0..20 {
                match &result {
                    Err(e) if keyutils::is_full(e) => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        result = entry.set_password(json);
                    }
                    _ => break,
                }
            }
            result
        }
        result => result,
    }
}

/// Deletes a value; returns whether anything was stored.
pub fn delete(key: &str) -> anyhow::Result<bool> {
    let cx = Context::current();
    let in_keychain = match entry(cx.store()?, key)?.delete_credential() {
        Ok(()) => true,
        Err(KeyringError::NoEntry) => false,
        Err(e) => return Err(e).with_context(|| format!("deleting keychain entry '{key}'")),
    };
    Ok(wsl::delete(&cx, key)? || in_keychain)
}

/// Deletes a value that was copied to another key. Where keys that differ
/// only in case are one (Windows' Credential Manager), that deletes the copy
/// too, so it is put back.
pub fn delete_original(old: &str, copy: &str) -> anyhow::Result<()> {
    let value = get::<serde_json::Value>(copy)?;
    delete(old)?;
    if let Some(value) = value
        && get::<serde_json::Value>(copy)?.is_none()
    {
        set(copy, &value)?;
    }
    Ok(())
}

/// Describes where secrets are kept, for `fob status`.
pub fn description() -> anyhow::Result<String> {
    let cx = Context::current();
    let store = &cx.store()?.name;
    if let Some(rest) = store.strip_prefix(test_files::NAME) {
        return Ok(format!(
            "unencrypted files in {} (tests only)",
            test_files::dir(rest)?.display()
        ));
    }
    if let Some(rest) = store.strip_prefix(vault::NAME) {
        return Ok(format!(
            "files encrypted with a passphrase in {}",
            vault::dir(rest, cx.state_dir())?.display()
        ));
    }
    Ok(if wsl::enabled(&cx) {
        format!(
            "{store}, persisted with Windows DPAPI in {}",
            wsl::dir(&cx)?.display()
        )
    } else if store == "keyutils" {
        "keyutils (lost on reboot)".to_string()
    } else {
        store.to_string()
    })
}

/// The kernel keyutils store's per-user quota. The kernel caps the keys
/// each user may keep, by default at 20,000 bytes (`kernel.keys.maxbytes`)
/// and 200 keys (`kernel.keys.maxkeys`); each profile's cached credentials
/// take a couple of kilobytes, so a few dozen profiles fill it, and a full
/// keyring fails every write with `EDQUOT`.
mod keyutils {
    use keyring_core::Error as KeyringError;

    /// Whether a store error is keyutils' quota being exhausted.
    pub fn is_full(e: &KeyringError) -> bool {
        #[cfg(target_os = "linux")]
        if let KeyringError::PlatformFailure(inner) = e {
            return matches!(
                inner.downcast_ref::<linux_keyutils::KeyError>(),
                Some(linux_keyutils::KeyError::QuotaExceeded)
            );
        }
        let _ = e;
        false
    }

    /// What to tell the user when keyutils is full.
    pub fn full_message() -> String {
        let limit = std::fs::read_to_string("/proc/sys/kernel/keys/maxbytes")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let limit = match limit {
            Some(bytes) => format!("{bytes} bytes"),
            None => "a few kilobytes".to_string(),
        };
        format!(
            "the kernel keyring is full: it keeps {limit} of keys per user \
             (kernel.keys.maxbytes); raise the limit with \
             `sudo sysctl -w kernel.keys.maxbytes=200000 kernel.keys.maxkeys=2000`, \
             or keep secrets in files with OMNIFOB_KEYRING=encrypted-file"
        )
    }

    /// Whether a keyutils key description, as `linux-keyutils-keyring-store`
    /// writes it (`keyring:<user>@<service>`), holds omnifob's cached
    /// credentials other than `keep`.
    #[cfg(any(target_os = "linux", test))]
    pub fn is_cached_credentials(description: &str, keep: &str) -> bool {
        description
            .strip_prefix("keyring:")
            .and_then(|d| d.strip_suffix(super::SERVICE))
            .and_then(|d| d.strip_suffix('@'))
            .is_some_and(|key| key.starts_with("credentials/") && key != keep)
    }

    /// Invalidates omnifob's expired cached credentials, except `keep`, in
    /// the session keyring and the keyrings linked to it (the persistent
    /// keyring); returns how many went. Credentials still valid stay: fetching
    /// them again could ask for an MFA code or mint another Cloudflare token.
    #[cfg(target_os = "linux")]
    pub fn evict_cached_credentials(keep: &str) -> usize {
        use linux_keyutils::{KeyRing, KeyRingIdentifier, KeyType, LinkNode};

        fn walk(ring: KeyRing, depth: usize, keep: &str, evicted: &mut usize) {
            let mut max = 64;
            let links = loop {
                match ring.get_links(max) {
                    Ok(links) => break links,
                    Err(linux_keyutils::KeyError::BufferTooSmall) if max < 65536 => max *= 4,
                    Err(_) => return,
                }
            };
            for node in links.iter() {
                match node {
                    LinkNode::KeyRing(inner) if depth < 2 => walk(*inner, depth + 1, keep, evicted),
                    LinkNode::Key(key) => {
                        let Ok(meta) = key.metadata() else { continue };
                        if meta.get_type() == KeyType::User
                            && is_cached_credentials(meta.get_description(), keep)
                            && key.read_to_vec().is_ok_and(|payload| is_expired(&payload))
                            && key.invalidate().is_ok()
                        {
                            *evicted += 1;
                        }
                    }
                    _ => {}
                }
            }
        }

        let Ok(session) = KeyRing::from_special_id(KeyRingIdentifier::Session, false) else {
            return 0;
        };
        let mut evicted = 0;
        walk(session, 0, keep, &mut evicted);
        if evicted > 0 {
            tracing::info!(
                "the kernel keyring was full; dropped {evicted} expired cached credentials to make room"
            );
        }
        evicted
    }

    /// Whether a cached credentials entry is of no further use: expired, or
    /// in a shape this release cannot read.
    #[cfg(any(target_os = "linux", test))]
    pub fn is_expired(payload: &[u8]) -> bool {
        serde_json::from_slice::<crate::cache::Entry>(payload)
            .map_or(true, |e| !e.credentials.is_fresh(jiff::Timestamp::now()))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn evict_cached_credentials(_keep: &str) -> usize {
        0
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_other_cached_credentials_are_evicted() {
            let keep = "credentials/acme/dev/ReadOnly";
            assert!(is_cached_credentials(
                "keyring:credentials/acme/prod/Admin@omnifob",
                keep
            ));
            assert!(!is_cached_credentials(
                &format!("keyring:{keep}@omnifob"),
                keep
            ));
            assert!(!is_cached_credentials(
                "keyring:aws-sso/acme/token@omnifob",
                keep
            ));
            assert!(!is_cached_credentials(
                "keyring:credentials/acme/prod/Admin@other-app",
                keep
            ));
            assert!(!is_cached_credentials("credentials/acme/prod/Admin", keep));
        }

        #[test]
        fn only_expired_or_unreadable_credentials_are_expired() {
            use crate::credentials::Credentials;
            let at = |offset: i64| {
                let c = Credentials {
                    expires_at: Some(
                        jiff::Timestamp::now()
                            .checked_add(jiff::SignedDuration::from_secs(offset))
                            .unwrap(),
                    ),
                    ..Credentials::default()
                };
                serde_json::to_vec(&serde_json::json!({ "bound_to": "x", "credentials": c }))
                    .unwrap()
            };
            assert!(is_expired(&at(-60)));
            assert!(!is_expired(&at(3600)));
            assert!(!is_expired(br#"{"bound_to":"x","credentials":{"env":{}}}"#));
            assert!(is_expired(b"not json"));
            // An earlier release's, which nothing uses any more.
            assert!(is_expired(
                br#"{"env":{"PAD":"x"},"expires_at":"2099-01-01T00:00:00Z"}"#
            ));
        }

        #[test]
        fn other_store_errors_are_not_a_full_keyring() {
            assert!(!is_full(&KeyringError::NoEntry));
            assert!(!is_full(&KeyringError::PlatformFailure("other".into())));
        }

        #[test]
        #[cfg(target_os = "linux")]
        fn exhausted_quota_is_a_full_keyring() {
            let e = KeyringError::PlatformFailure(linux_keyutils::KeyError::QuotaExceeded.into());
            assert!(is_full(&e));
        }
    }
}

/// Persistence for WSL, where the kernel keyring forgets everything on
/// reboot. Values are encrypted with Windows DPAPI for the current Windows
/// user, through `powershell.exe`, and written to files. Only long-lived
/// values are persisted; cached credentials are cheap to recreate. Set
/// `OMNIFOB_WSL_DPAPI=0` to turn this off.
mod wsl {
    use anyhow::{Context as _, bail};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use crate::Context;

    const PROTECT: &str = "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))";
    const UNPROTECT: &str = "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))";

    pub fn enabled(cx: &Context) -> bool {
        let Ok(store) = cx.store() else {
            return false;
        };
        *store.wsl.get_or_init(|| {
            cfg!(target_os = "linux")
                && store.name == "keyutils"
                && cx.wsl_dpapi()
                && crate::platform::is_wsl()
                && crate::platform::wsl_interop()
                && crate::platform::on_path("powershell.exe")
        })
    }

    pub fn dir(cx: &Context) -> anyhow::Result<PathBuf> {
        Ok(cx.state_dir()?.join("vault"))
    }

    /// Not cached credentials, nor the generations they belong to: both may
    /// go when the kernel's keyring does.
    pub fn persisted(key: &str) -> bool {
        !matches!(
            key.split('/').next(),
            Some("credentials" | super::GENERATION_KEY)
        )
    }

    fn file(cx: &Context, key: &str) -> anyhow::Result<PathBuf> {
        Ok(crate::files::key_file(&dir(cx)?, key, ".dpapi"))
    }

    /// How long one DPAPI call may take. A cold `powershell.exe` start
    /// through WSL interop takes a few seconds; a call that hangs (interop
    /// wedged, Windows asleep) must not hang every command with it.
    const TIMEOUT: Duration = Duration::from_secs(30);

    /// Runs a DPAPI script with base64 on stdin; returns base64 from stdout.
    fn dpapi(script: &str, input_b64: &str) -> anyhow::Result<String> {
        let mut command = crate::platform::command("powershell.exe");
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
        run(command, input_b64, TIMEOUT)
    }

    /// Runs `command` with `input` on stdin and returns its trimmed stdout.
    /// The child is always reaped: killed after `timeout`, and waited for
    /// when writing its input fails.
    fn run(mut command: Command, input: &str, timeout: Duration) -> anyhow::Result<String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting powershell.exe for Windows DPAPI")?;
        // Input and both outputs each get a thread, so a full pipe on one
        // side never blocks the others, nor the deadline below.
        let input = child.stdin.take().map(|mut stdin| {
            let input = input.as_bytes().to_vec();
            std::thread::spawn(move || stdin.write_all(&input))
        });
        let drain = |pipe: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut out = Vec::new();
                if let Some(mut pipe) = pipe {
                    let _ = pipe.read_to_end(&mut out);
                }
                out
            })
        };
        let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
        let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "Windows DPAPI did not answer within {} s (powershell.exe was stopped)",
                    timeout.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let written = input.map(|t| t.join());
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        if !status.success() {
            bail!(
                "Windows DPAPI failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            );
        }
        if let Some(Ok(Err(e))) = written {
            return Err(e).context("writing to powershell.exe for Windows DPAPI");
        }
        Ok(String::from_utf8(stdout)?.trim().to_string())
    }

    // Each function checks `persisted` before `enabled`, so a cached
    // credential lookup never needs to learn whether Windows is reachable.

    pub fn write(cx: &Context, key: &str, json: &str) -> anyhow::Result<()> {
        if !persisted(key) || !enabled(cx) {
            return Ok(());
        }
        let sealed = dpapi(PROTECT, &BASE64.encode(json.as_bytes()))?;
        // The directory and file are the user's only: even sealed, the file
        // names give away integrations and profiles.
        crate::files::create_private_dir(cx.state_dir()?)?;
        crate::files::write_private(&file(cx, key)?, sealed)
    }

    pub fn read(cx: &Context, key: &str) -> anyhow::Result<Option<String>> {
        if !persisted(key) || !enabled(cx) {
            return Ok(None);
        }
        let sealed = match std::fs::read_to_string(file(cx, key)?) {
            Ok(sealed) => sealed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let plain = BASE64
            .decode(dpapi(UNPROTECT, sealed.trim())?)
            .context("decoding the output of Windows DPAPI")?;
        Ok(Some(String::from_utf8(plain)?))
    }

    pub fn delete(cx: &Context, key: &str) -> anyhow::Result<bool> {
        if !persisted(key) || !enabled(cx) {
            return Ok(false);
        }
        match std::fs::remove_file(file(cx, key)?) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use base64::Engine;

        // Encoded by the hand-rolled base64 this replaced, and by
        // PowerShell's [Convert]::ToBase64String, which writes the sealed
        // files: standard alphabet, padded.
        const KNOWN: [(&str, &str); 8] = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("{\"k\":\"v\u{e9}?>~\"}", "eyJrIjoidsOpPz5+In0="),
        ];

        #[cfg(unix)]
        #[test]
        fn run_returns_stdout_and_stops_a_hung_child() {
            use std::process::Command;
            use std::time::{Duration, Instant};

            let out = super::run(Command::new("cat"), "Zm9v\n", Duration::from_secs(10));
            assert_eq!(out.unwrap(), "Zm9v");

            let mut failing = Command::new("sh");
            failing.args(["-c", "echo nope >&2; exit 3"]);
            let e = super::run(failing, "", Duration::from_secs(10)).unwrap_err();
            assert!(e.to_string().contains("nope"), "{e}");

            let mut hung = Command::new("sleep");
            hung.arg("30");
            let started = Instant::now();
            let e = super::run(hung, "", Duration::from_millis(200)).unwrap_err();
            assert!(e.to_string().contains("did not answer"), "{e}");
            assert!(started.elapsed() < Duration::from_secs(10));
        }

        #[test]
        fn base64_matches_what_was_stored() {
            for (plain, encoded) in KNOWN {
                assert_eq!(super::BASE64.encode(plain.as_bytes()), encoded);
                assert_eq!(super::BASE64.decode(encoded).unwrap(), plain.as_bytes());
            }
        }
    }
}

/// A store of plaintext files, for end-to-end tests of the command line
/// only: `OMNIFOB_KEYRING=test-plaintext-files:<absolute dir>`.
///
/// Tests run the `fob` binary, so each command is a new process and the
/// in-memory store ([`Keychain::Memory`]) would forget everything between
/// commands; this store keeps secrets where the next command finds them,
/// without touching the real keychain. It does not protect them at all:
/// every secret is written unencrypted, one file per key, named by
/// [`crate::files::key_file`] (so `aws-sso/acme/token` is
/// `aws-sso%2Facme%2Ftoken`). To keep it from being
/// chosen by accident, it needs an absolute directory, says so on stderr
/// whenever it is used, and on Unix creates the directory `0700` and the
/// files `0600`. Never use it for real credentials.
pub mod test_files {
    use std::any::Any;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use anyhow::bail;
    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Credential, Entry, Error, Result};

    /// What `OMNIFOB_KEYRING` starts with to choose this store.
    pub const NAME: &str = "test-plaintext-files";

    /// The directory from what follows [`NAME`] in `OMNIFOB_KEYRING`, which
    /// must be `:<absolute dir>`.
    pub fn dir(rest: &str) -> anyhow::Result<PathBuf> {
        let Some(dir) = rest.strip_prefix(':').filter(|d| !d.is_empty()) else {
            bail!(
                "OMNIFOB_KEYRING={NAME}{rest} needs a directory: {NAME}:<absolute dir> (for tests only; it stores secrets unencrypted)"
            );
        };
        let dir = PathBuf::from(dir);
        if !dir.is_absolute() {
            bail!(
                "OMNIFOB_KEYRING={NAME}:{} needs an absolute directory",
                dir.display()
            );
        }
        Ok(dir)
    }

    #[derive(Debug)]
    pub struct Store {
        dir: PathBuf,
    }

    impl Store {
        pub fn new(dir: &Path) -> anyhow::Result<Arc<Self>> {
            crate::files::create_private_dir(dir)?;
            Ok(Arc::new(Self {
                dir: dir.to_path_buf(),
            }))
        }
    }

    impl CredentialStoreApi for Store {
        fn vendor(&self) -> String {
            "omnifob test-plaintext-files".to_string()
        }

        fn id(&self) -> String {
            self.dir.display().to_string()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            _modifiers: Option<&HashMap<&str, &str>>,
        ) -> Result<Entry> {
            Ok(Entry::new_with_credential(Arc::new(File {
                service: service.to_string(),
                user: user.to_string(),
                path: crate::files::key_file(&self.dir, user, ""),
            })))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[derive(Debug)]
    struct File {
        service: String,
        user: String,
        path: PathBuf,
    }

    fn platform(e: std::io::Error) -> Error {
        Error::PlatformFailure(Box::new(e))
    }

    impl CredentialApi for File {
        /// Writes a temporary file and renames it over the old one, so a
        /// command reading at the same time never sees half a secret.
        fn set_secret(&self, secret: &[u8]) -> Result<()> {
            crate::files::write_private(&self.path, secret)
                .map_err(|e| Error::PlatformFailure(e.into()))
        }

        fn get_secret(&self) -> Result<Vec<u8>> {
            match std::fs::read(&self.path) {
                Ok(secret) => Ok(secret),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NoEntry),
                Err(e) => Err(platform(e)),
            }
        }

        fn delete_credential(&self) -> Result<()> {
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NoEntry),
                Err(e) => Err(platform(e)),
            }
        }

        fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
            self.get_secret().map(|_| None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            Some((self.service.clone(), self.user.clone()))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_directory_must_be_given_and_absolute() {
            for rest in ["", ":", "x", ":relative/dir"] {
                assert!(dir(rest).is_err(), "{rest:?}");
            }
            let absolute = std::env::temp_dir().join("omnifob-test-files");
            let rest = format!(":{}", absolute.display());
            assert_eq!(dir(&rest).unwrap(), absolute);
        }

        #[test]
        fn secrets_are_kept_in_private_files() {
            let root =
                std::env::temp_dir().join(format!("omnifob-test-files-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let dir = root.join("keyring");
            let store = Store::new(&dir).unwrap();
            let entry = store.build("omnifob", "aws-sso/acme/token", None).unwrap();
            assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
            entry.set_password("{\"a\":1}").unwrap();
            entry.set_password("{\"a\":2}").unwrap();
            assert_eq!(entry.get_password().unwrap(), "{\"a\":2}");
            let path = dir.join("aws-sso%2Facme%2Ftoken");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":2}");
            let names: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, ["aws-sso%2Facme%2Ftoken"], "no temporary files");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode(&dir), 0o700);
                assert_eq!(mode(&path), 0o600);
            }
            entry.delete_credential().unwrap();
            assert!(matches!(entry.delete_credential(), Err(Error::NoEntry)));
            assert!(!path.exists());
            std::fs::remove_dir_all(&root).unwrap();
        }
    }
}

/// An exclusive lock shared by every omnifob process on this machine,
/// released when dropped. It guards read-modify-write of a stored value, such
/// as renewing a session with a refresh token that only works once.
pub struct Lock(#[allow(dead_code)] Held);

enum Held {
    /// Held while the file is open.
    File(#[allow(dead_code)] std::fs::File),
    /// A lock within this process, for an in-memory keychain, which no
    /// other process shares; it needs no state directory.
    Local(LocalName),
}

/// A lock's name among those of one in-memory keychain, which is kept alive
/// so that no other takes its address.
#[derive(Clone)]
struct LocalName(Arc<CredentialStore>, String);

impl LocalName {
    fn key(&self) -> (usize, String) {
        (Arc::as_ptr(&self.0).addr(), self.1.clone())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Held::Local(name) = self {
            local_locks().remove(&name.key());
        }
    }
}

fn local_locks() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<(usize, String)>> {
    static LOCKS: std::sync::Mutex<std::collections::BTreeSet<(usize, String)>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    LOCKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The lock called `name`, being taken.
enum Attempt {
    File(std::fs::File, std::path::PathBuf),
    Local(LocalName),
}

impl Attempt {
    fn open(name: &str) -> anyhow::Result<Self> {
        let cx = Context::current();
        if let Ok(store) = cx.store()
            && store.in_memory()
        {
            return Ok(Attempt::Local(LocalName(
                store.inner().clone(),
                name.to_string(),
            )));
        }
        let (file, path) = open_lock(name)?;
        Ok(Attempt::File(file, path))
    }

    /// `Ok` with the lock when taken, or `None` when given up on; `Err` with
    /// the attempt to try again.
    fn take(self, deadline: std::time::Instant) -> anyhow::Result<Result<Option<Lock>, Attempt>> {
        match self {
            Attempt::File(file, path) => Ok(match try_lock_file(&file, &path, deadline)? {
                Some(true) => Ok(Some(Lock(Held::File(file)))),
                Some(false) => Ok(None),
                None => Err(Attempt::File(file, path)),
            }),
            Attempt::Local(name) => Ok(if local_locks().insert(name.key()) {
                Ok(Some(Lock(Held::Local(name))))
            } else if std::time::Instant::now() < deadline {
                Err(Attempt::Local(name))
            } else {
                Ok(None)
            }),
        }
    }
}

/// Takes the lock called `name`, waiting up to `timeout`; `None` when
/// another holds it that long. The caller decides whether it can go ahead
/// without: only where that costs a repeated request, never where it could
/// undo what the other writes.
pub async fn try_lock(name: &str, timeout: std::time::Duration) -> anyhow::Result<Option<Lock>> {
    let mut attempt = Attempt::open(name)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match attempt.take(deadline)? {
            Ok(taken) => return Ok(taken),
            Err(again) => attempt = again,
        }
        tokio::time::sleep(LOCK_POLL).await;
    }
}

/// [`try_lock`] for synchronous callers, which waits on this thread. Meant
/// for locks held only as long as a file is read and written back.
pub fn try_lock_blocking(name: &str, timeout: std::time::Duration) -> anyhow::Result<Option<Lock>> {
    let mut attempt = Attempt::open(name)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match attempt.take(deadline)? {
            Ok(taken) => return Ok(taken),
            Err(again) => attempt = again,
        }
        std::thread::sleep(LOCK_POLL);
    }
}

const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(50);

fn open_lock(name: &str) -> anyhow::Result<(std::fs::File, std::path::PathBuf)> {
    let path = lock_dir()?.join(lock_file_name(name));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    Ok((file, path))
}

/// One attempt: `Some(true)` when taken, `Some(false)` when the deadline
/// passed, `None` to try again.
fn try_lock_file(
    file: &std::fs::File,
    path: &std::path::Path,
    deadline: std::time::Instant,
) -> anyhow::Result<Option<bool>> {
    match file.try_lock() {
        Ok(()) => Ok(Some(true)),
        Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => Ok(None),
        Err(std::fs::TryLockError::WouldBlock) => {
            tracing::debug!("{} is still locked", path.display());
            Ok(Some(false))
        }
        Err(std::fs::TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// The directory of lock files, `locks` in the state directory, created
/// private if missing.
pub fn lock_dir() -> anyhow::Result<std::path::PathBuf> {
    let state = crate::paths::state_dir()?;
    crate::files::create_private_dir(&state)?;
    let dir = state.join("locks");
    crate::files::create_private_dir(&dir)?;
    Ok(dir)
}

/// The file name of the lock called `name`: `<name>.lock`, with `name`
/// encoded by [`crate::files::opaque_name`] so distinct names never share a
/// lock.
pub fn lock_file_name(name: &str) -> String {
    format!("{}.lock", crate::files::opaque_name(name))
}

/// Key for the generation all cached credentials belong to, and the start
/// of the keys for each integration's ([`crate::cache`]).
pub(crate) const GENERATION_KEY: &str = "generation";

/// Key for the cached credentials of a profile.
pub fn credentials_key(profile_id: &str) -> String {
    format!("credentials/{profile_id}")
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn the_secret_service_is_skipped_only_without_a_bus_socket() {
        use std::ffi::OsStr;
        let dir = std::env::temp_dir().join(format!("omnifob-bus-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime = Some(dir.as_os_str());
        assert!(!super::session_bus_may_exist(None, runtime));
        let address = Some(OsStr::new("unix:path=/elsewhere"));
        assert!(super::session_bus_may_exist(address, runtime));
        assert!(super::session_bus_may_exist(None, None));
        std::fs::write(dir.join("bus"), "").unwrap();
        assert!(super::session_bus_may_exist(None, runtime));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An in-memory keychain locks within the process, with no state
    /// directory to keep lock files in.
    #[test]
    fn in_memory_keychains_lock_without_a_state_directory() {
        let cx = crate::Context::builder()
            .keychain(super::Keychain::Memory)
            .build();
        let _entered = cx.enter();
        let short = std::time::Duration::from_millis(100);
        let held = super::try_lock_blocking("renew-x", short).unwrap();
        assert!(held.is_some());
        assert!(
            super::try_lock_blocking("renew-x", short)
                .unwrap()
                .is_none()
        );
        assert!(
            super::try_lock_blocking("renew-y", short)
                .unwrap()
                .is_some()
        );
        // Another in-memory keychain shares nothing, and a context sharing
        // this one shares its locks.
        let locked = |keychain| {
            let cx = crate::Context::builder().keychain(keychain).build();
            let _entered = cx.enter();
            super::try_lock_blocking("renew-x", short).unwrap()
        };
        assert!(locked(super::Keychain::Memory).is_some());
        assert!(locked(cx.shared_keychain().unwrap()).is_none());
        drop(held);
        assert!(
            super::try_lock_blocking("renew-x", short)
                .unwrap()
                .is_some()
        );
    }

    /// In memory and with files alike, a lock is had by one at a time and
    /// let go when its holder is dropped half-way, as a cancelled call is.
    #[tokio::test]
    async fn a_lock_is_let_go_when_its_holder_is_dropped() {
        let state = std::env::temp_dir().join(format!("omnifob-lock-{}", std::process::id()));
        let files =
            super::test_files::NAME.to_string() + ":" + &state.join("keyring").to_string_lossy();
        for keychain in [super::Keychain::Memory, super::Keychain::Named(files)] {
            let cx = crate::Context::builder()
                .state_dir(&state)
                .keychain(keychain)
                .build();
            cx.scope(async {
                let short = std::time::Duration::from_millis(100);
                let taken = async || super::try_lock("sign-in-dropped", short).await.unwrap();
                let holder = async {
                    let _lock = taken().await.unwrap();
                    std::future::pending::<()>().await;
                };
                let mut holder = Box::pin(holder);
                tokio::select! {
                    () = &mut holder => unreachable!(),
                    second = async {
                        tokio::time::sleep(short).await;
                        taken().await
                    } => assert!(second.is_none()),
                }
                drop(holder);
                assert!(taken().await.is_some());
            })
            .await;
        }
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn distinct_lock_names_never_share_a_file() {
        assert_eq!(super::lock_file_name("aws-sso-acme"), "aws-sso-acme.lock");
        assert_eq!(
            super::lock_file_name("credentials-acme/111111111111/Admin"),
            "credentials-acme%2F111111111111%2F%41dmin.lock"
        );
        // With `_` for every other character these were one lock.
        assert_ne!(
            super::lock_file_name("credentials-a/b_c/d"),
            super::lock_file_name("credentials-a/b/c_d")
        );
    }

    /// An entry an older release wrote in another shape reads as absent, so
    /// the sign-in is asked for again instead of every command failing.
    #[test]
    fn an_entry_that_does_not_decode_reads_as_absent() {
        #[derive(serde::Deserialize)]
        struct Now {
            #[allow(dead_code)]
            client_id: String,
        }
        let cx = crate::Context::builder()
            .keychain(super::Keychain::Memory)
            .build();
        let _entered = cx.enter();
        super::set(
            "cloudflare/cf/oauth",
            &serde_json::json!({ "refresh_token": "r" }),
        )
        .unwrap();
        assert!(super::get::<Now>("cloudflare/cf/oauth").unwrap().is_none());
        super::set(
            "cloudflare/cf/oauth",
            &serde_json::json!({ "client_id": "c" }),
        )
        .unwrap();
        assert!(super::get::<Now>("cloudflare/cf/oauth").unwrap().is_some());
    }

    #[test]
    fn deleting_an_original_keeps_its_copy() {
        let cx = crate::Context::builder()
            .keychain(super::Keychain::Memory)
            .build();
        let _entered = cx.enter();
        super::set("k", &"v").unwrap();
        // As where the store takes the two names for one.
        super::delete_original("k", "k").unwrap();
        assert_eq!(super::get::<String>("k").unwrap().as_deref(), Some("v"));
        super::set("copy", &"v").unwrap();
        super::delete_original("k", "copy").unwrap();
        assert_eq!(super::get::<String>("k").unwrap(), None);
        assert_eq!(super::get::<String>("copy").unwrap().as_deref(), Some("v"));
    }
}
