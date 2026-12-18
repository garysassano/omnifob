//! An encrypted file vault, for machines without a keychain that keeps
//! secrets across reboots (headless Linux, containers):
//! `OMNIFOB_KEYRING=encrypted-file`, or `encrypted-file:<absolute dir>`.
//!
//! Each secret is one file, named like the keychain key it holds
//! ([`crate::files::key_file`]) with `.sealed` added, and
//! encrypted with AES-256-GCM under a key derived from a passphrase with
//! PBKDF2-HMAC-SHA256 ([`ITERATIONS`] iterations, a random 16 byte salt).
//! The key name or its digest is bound into the associated data, so a file moved to another name
//! does not open. `vault.json` holds the salt, the iteration count and a
//! known value sealed with the key, which tells a wrong passphrase from a
//! damaged file.
//!
//! The passphrase comes from the context: `OMNIFOB_VAULT_PASSPHRASE`, else
//! its passphrase prompt (the command line asks in the terminal). The
//! library never reads a terminal. On Linux the derived key is then kept in
//! the kernel keyring until reboot, so the passphrase is asked once per
//! boot; `OMNIFOB_VAULT_KEY_CACHE=0` turns that off. The vault is unlocked
//! only when a secret is read or written: looking up a key that has no file
//! needs no passphrase.

use std::any::Any;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, bail};
use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use keyring_core::api::{CredentialApi, CredentialStoreApi};
use keyring_core::{Credential, Entry, Error, Result};
use serde::{Deserialize, Serialize};

use crate::context::{PassphraseRequest, VaultUnlock};

/// What `OMNIFOB_KEYRING` starts with to choose this store.
pub const NAME: &str = "encrypted-file";

/// PBKDF2-HMAC-SHA256 iterations for a new vault: OWASP's recommendation
/// for that function (2023). `aws-lc-rs`, omnifob's cryptography, offers
/// no memory-hard function (scrypt, Argon2). The count is stored with the
/// vault, so a later release can raise it for new vaults.
pub const ITERATIONS: u32 = 600_000;

/// The shortest passphrase a new vault takes.
pub const MIN_PASSPHRASE: usize = 12;

const HEADER: &str = "vault.json";
const SUFFIX: &str = ".sealed";
/// Taken shared while a secret is read, written or deleted, and exclusive
/// while the vault is re-keyed, so no process seals with a key that is being
/// replaced.
const LOCK: &str = "vault.lock";
/// Present while a re-key writes its files: `vault.json` and the sealed files
/// staged beside their originals with [`STAGED`] added. It holds a
/// [`Pending`] record, written before anything is staged; the header in
/// place then says whether the re-key committed, so the staged files replace
/// the originals, or not, so they are dropped.
const REKEY_MARKER: &str = "rekey.pending";
const STAGED: &str = ".rekey";
/// Current vault format: AAD binds `format`, domain (`check` vs `secret`),
/// length-prefixed `service`, and `user`, and non-default services get their
/// own subdirectory under `services/`.
const FORMAT: u8 = 2;
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
/// Sealed with the key into `vault.json`, to check a passphrase.
const CHECK: &[u8] = b"omnifob encrypted-file vault";
/// The kernel keyring service the derived key is kept under.
#[cfg(target_os = "linux")]
const KEY_CACHE_SERVICE: &str = "omnifob-vault-key";

/// The vault's directory from what follows [`NAME`] in `OMNIFOB_KEYRING`:
/// nothing (the `encrypted` directory in `state_dir`) or `:<absolute dir>`.
/// `state_dir` is needed only for the default directory, so an explicit
/// absolute one works without a state directory.
pub fn dir(rest: &str, state_dir: anyhow::Result<&Path>) -> anyhow::Result<PathBuf> {
    if rest.is_empty() {
        return Ok(state_dir?.join("encrypted"));
    }
    let Some(dir) = rest.strip_prefix(':').filter(|d| !d.is_empty()) else {
        bail!("OMNIFOB_KEYRING={NAME}{rest} is not a store: use {NAME}, or {NAME}:<absolute dir>");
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

#[derive(Serialize, Deserialize)]
struct Header {
    format: u8,
    kdf: String,
    iterations: u32,
    salt: String,
    check: String,
}

const KDF: &str = "pbkdf2-hmac-sha256";

/// What a re-key is about to change, in [`REKEY_MARKER`]. Recovery decides
/// from which of the two salts the header in place has, never from a file
/// that is missing: a second interruption, or a write a power loss undid,
/// could have removed that one either way.
#[derive(Serialize, Deserialize)]
struct Pending {
    /// The salt of the header being replaced.
    old_salt: String,
    /// The salt of the header replacing it.
    new_salt: String,
    /// Each sealed file re-sealed, relative to the vault's directory.
    files: Vec<PathBuf>,
}

/// The store: its entries share one `Vault`, so the vault is unlocked
/// once per process.
#[derive(Debug)]
pub struct Store(Arc<Vault>);

struct Vault {
    dir: PathBuf,
    unlock: VaultUnlock,
    /// The key, with the salt of the header it was unlocked with: a header
    /// with another salt means another process re-keyed the vault.
    key: Mutex<Option<(String, Arc<RandomizedNonceKey>)>>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub(crate) fn new(dir: &Path, unlock: VaultUnlock) -> anyhow::Result<Arc<Self>> {
        crate::files::create_private_dir(dir)?;
        Ok(Arc::new(Self(Arc::new(Vault {
            dir: dir.to_path_buf(),
            unlock,
            key: Mutex::new(None),
        }))))
    }
}

impl Vault {
    fn header_path(&self) -> PathBuf {
        self.dir.join(HEADER)
    }

    fn file_for(&self, service: &str, user: &str) -> PathBuf {
        if service != super::SERVICE {
            let dir = self
                .dir
                .join("services")
                .join(crate::files::encode_key_filename(service));
            crate::files::key_file(&dir, user, SUFFIX)
        } else {
            crate::files::key_file(&self.dir, user, SUFFIX)
        }
    }

    /// The vault's key, unlocking (or creating) the vault on first use, and
    /// again when the header's salt changed since: another process re-keyed
    /// it, and a secret sealed with the old key would never open again.
    fn key(&self) -> anyhow::Result<Arc<RandomizedNonceKey>> {
        let mut held = self.key.lock().unwrap_or_else(|e| e.into_inner());
        let header = self.read_header()?;
        if let (Some((salt, key)), Some(header)) = (&*held, &header)
            && *salt == header.salt
        {
            return Ok(key.clone());
        }
        let (salt, key) = match header {
            Some(header) => {
                let key = self.unlock_with(&header, None)?;
                (header.salt, key)
            }
            None => self.create()?,
        };
        let key = Arc::new(key);
        *held = Some((salt, key.clone()));
        Ok(key)
    }

    /// Takes the vault's lock, shared or exclusive, until the file returned
    /// is dropped. Taken shared, a re-key interrupted before is finished or
    /// undone first; taken exclusive, that is the caller's to do with
    /// [`Vault::finish_rekey`].
    fn lock(&self, exclusive: bool) -> anyhow::Result<std::fs::File> {
        crate::files::create_private_dir(&self.dir)?;
        let path = self.dir.join(LOCK);
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let open = || {
            options
                .open(&path)
                .with_context(|| format!("opening {}", path.display()))
        };
        let marker = self.dir.join(REKEY_MARKER);
        loop {
            let file = open()?;
            if exclusive {
                file.lock()
            } else {
                file.lock_shared()
            }
            .with_context(|| format!("locking {}", path.display()))?;
            // Looked for once the lock is held: a re-key that stopped while
            // this waited for it left the marker after any look before.
            if exclusive || !try_exists(&marker)? {
                return Ok(file);
            }
            drop(file);
            let file = open()?;
            file.lock()
                .with_context(|| format!("locking {}", path.display()))?;
            self.finish_rekey()?;
        }
    }

    /// Finishes or undoes a re-key that stopped part-way, with the vault's
    /// lock held exclusively. The header in place decides: the new salt means
    /// the re-key committed, the old one that it did not, and any other state
    /// is refused rather than guessed at. Every directory the re-key touched
    /// is synced before the marker goes, including those an earlier recovery
    /// already changed, so a power loss cannot undo half of it.
    fn finish_rekey(&self) -> anyhow::Result<Option<Recovered>> {
        let marker = self.dir.join(REKEY_MARKER);
        let text = match std::fs::read_to_string(&marker) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", marker.display())),
        };
        let refuse = |why: &str| {
            anyhow::anyhow!(
                "the encrypted vault in {} has an interrupted re-key that cannot be finished or undone safely: {why}; nothing was changed, and its files are as they were left",
                self.dir.display()
            )
        };
        let pending: Pending = serde_json::from_str(&text).map_err(|_| {
            refuse(&format!(
                "{} does not say what it changed",
                marker.display()
            ))
        })?;
        let mut files = Vec::with_capacity(pending.files.len());
        for file in &pending.files {
            // Only names inside the vault's directory, as a re-key writes them.
            if !file
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
            {
                return Err(refuse(&format!(
                    "{} names {}",
                    marker.display(),
                    file.display()
                )));
            }
            files.push(self.dir.join(file));
        }
        let staged_header = self.dir.join(format!("{HEADER}{STAGED}"));
        let installed = self
            .read_header()?
            .ok_or_else(|| refuse(&format!("{HEADER} is missing")))?
            .salt;
        let recovered = if installed == pending.new_salt {
            for path in &files {
                let staged = staged(path);
                if try_exists(&staged)? {
                    std::fs::rename(&staged, path)
                        .with_context(|| format!("renaming {} into place", staged.display()))?;
                } else if !try_exists(path)? {
                    return Err(refuse(&format!("{} is missing", path.display())));
                }
            }
            remove_if_there(&staged_header)?;
            Recovered::RolledForward
        } else if installed == pending.old_salt {
            for path in &files {
                remove_if_there(&staged(path))?;
            }
            remove_if_there(&staged_header)?;
            Recovered::RolledBack
        } else {
            return Err(refuse(&format!(
                "{HEADER} is neither the header it replaced nor the one it wrote"
            )));
        };
        sync_parents(files.iter().chain([&staged_header]))?;
        crate::files::remove_durable(&marker)
            .with_context(|| format!("removing {}", marker.display()))?;
        match recovered {
            Recovered::RolledBack => tracing::warn!(
                "undid an interrupted re-key of the encrypted vault in {}: it still takes the old passphrase",
                self.dir.display()
            ),
            Recovered::RolledForward => tracing::warn!(
                "finished an interrupted re-key of the encrypted vault in {}: it takes the new passphrase",
                self.dir.display()
            ),
        }
        Ok(Some(recovered))
    }

    /// The directories that hold sealed files: the vault's, and one per
    /// service other than omnifob's under `services/`.
    fn sealed_dirs(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut dirs = vec![self.dir.clone()];
        let services = self.dir.join("services");
        let entries = match std::fs::read_dir(&services) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dirs),
            Err(e) => return Err(e).with_context(|| format!("reading {}", services.display())),
        };
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() {
                dirs.push(path);
            }
        }
        Ok(dirs)
    }

    fn read_header(&self) -> anyhow::Result<Option<Header>> {
        let text = match crate::files::retry_busy(|| std::fs::read_to_string(self.header_path())) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", self.header_path().display()));
            }
        };
        let header: Header = crate::redact::from_json(&text)
            .with_context(|| format!("{} is not a vault header", self.header_path().display()))?;
        if header.format != FORMAT || header.kdf != KDF {
            bail!(
                "{} is a vault of a format this omnifob does not know ({} {}); update omnifob",
                self.header_path().display(),
                header.format,
                header.kdf
            );
        }
        Ok(Some(header))
    }

    /// Opens an existing vault: with the key kept since boot, else with the
    /// passphrase (`passphrase`, when the caller already has it).
    fn unlock_with(
        &self,
        header: &Header,
        passphrase: Option<String>,
    ) -> anyhow::Result<RandomizedNonceKey> {
        let salt = BASE64
            .decode(&header.salt)
            .context("the vault's salt is not base64")?;
        // A tampered header must neither make every unlock take hours nor
        // weaken the key with a short salt or few iterations.
        if salt.len() < SALT_LEN {
            anyhow::bail!("the vault's salt is shorter than {SALT_LEN} bytes");
        }
        if !(ITERATIONS / 2..=ITERATIONS * 10).contains(&header.iterations) {
            anyhow::bail!(
                "the vault's iteration count {} is outside {}..={}",
                header.iterations,
                ITERATIONS / 2,
                ITERATIONS * 10
            );
        }
        let iterations =
            NonZeroU32::new(header.iterations).context("the vault has 0 iterations")?;
        let cache_id = BASE64.encode(&salt);
        if passphrase.is_none()
            && self.unlock.cache_key
            && let Some(bytes) = key_cache::get(&cache_id)
            && let Ok(key) = check(header, &bytes)
        {
            return Ok(key);
        }
        let passphrase = match passphrase {
            Some(p) => p,
            None => self.passphrase(false)?,
        };
        let bytes = derive(&passphrase, &salt, iterations);
        let key = check(header, &bytes).map_err(|_| {
            anyhow::anyhow!(
                "wrong passphrase for the encrypted vault in {}",
                self.dir.display()
            )
        })?;
        if self.unlock.cache_key {
            key_cache::set(&cache_id, &bytes);
        }
        Ok(key)
    }

    /// Creates the vault: a new passphrase, a random salt and the header.
    /// Another process creating it at the same time wins; this one then
    /// opens that vault with the same passphrase. Refused when sealed files
    /// are there without the header: a new salt would make them never open
    /// again, even with the same passphrase.
    fn create(&self) -> anyhow::Result<(String, RandomizedNonceKey)> {
        if self.has_sealed_files()? {
            bail!(
                "{} holds sealed secrets but no {HEADER}, whose salt they were sealed with; restore {HEADER} from a backup, or move the {SUFFIX} files away to start a new vault",
                self.dir.display()
            );
        }
        let passphrase = self.passphrase(true)?;
        if passphrase.chars().count() < MIN_PASSPHRASE {
            bail!("the encrypted vault's passphrase needs at least {MIN_PASSPHRASE} characters");
        }
        let mut salt = [0u8; SALT_LEN];
        aws_lc_rs::rand::fill(&mut salt).map_err(|_| anyhow::anyhow!("no system randomness"))?;
        let iterations = NonZeroU32::new(ITERATIONS).expect("not zero");
        let bytes = derive(&passphrase, &salt, iterations);
        let key = aead_key(&bytes)?;
        let header = Header {
            format: FORMAT,
            kdf: KDF.to_string(),
            iterations: ITERATIONS,
            salt: BASE64.encode(salt),
            check: BASE64.encode(seal(&key, &check_aad(), CHECK)?),
        };
        // Written aside and linked into place, which fails if the header
        // appeared meanwhile, so two processes never both create a vault.
        // The name is the process's and a counter's, so two threads of one
        // process do not share it.
        static STAGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = STAGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let staged = self
            .dir
            .join(format!("{HEADER}.{}.{n}.new", std::process::id()));
        let contents = serde_json::to_vec_pretty(&header)?;
        crate::files::write_private(&staged, &contents)?;
        let linked = match std::fs::hard_link(&staged, self.header_path()) {
            // File systems without hard links (FUSE, 9p, sshfs): created in
            // place instead, which fails as well if it exists.
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                tracing::debug!("no hard link for the vault header ({e}); creating it in place");
                create_new_private(&self.header_path(), &contents)
            }
            other => other,
        };
        let _ = std::fs::remove_file(&staged);
        match linked {
            Ok(()) => {
                // A secret sealed with this key next must not outlast the
                // header that opens it.
                crate::files::sync_dir(&self.dir)?;
                if self.unlock.cache_key {
                    key_cache::set(&BASE64.encode(salt), &bytes);
                }
                Ok((BASE64.encode(salt), key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let header = self.read_header()?.context("the vault header vanished")?;
                let key = self.unlock_with(&header, Some(passphrase))?;
                Ok((header.salt, key))
            }
            Err(e) => Err(e).with_context(|| format!("creating {}", self.header_path().display())),
        }
    }

    /// Whether the directory holds any sealed secret.
    fn has_sealed_files(&self) -> anyhow::Result<bool> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.dir.display())),
        };
        for entry in entries {
            if entry?.file_name().to_string_lossy().ends_with(SUFFIX) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn passphrase(&self, new: bool) -> anyhow::Result<String> {
        if let Some(passphrase) = &self.unlock.passphrase {
            return Ok(passphrase.clone());
        }
        // While a command runs (the endpoints `fob exec` serves), a prompt
        // would fight the command for the terminal.
        let prompt = self
            .unlock
            .prompt
            .as_ref()
            .filter(|_| !crate::prompt::is_unattended());
        let Some(prompt) = prompt else {
            // An agent is not pointed at the variable: the passphrase is the
            // person's, entered in their terminal.
            let variable = if crate::Context::current().agent().is_some() {
                ""
            } else {
                ", or set OMNIFOB_VAULT_PASSPHRASE"
            };
            let message = if new {
                format!(
                    "creating the encrypted vault in {} needs a passphrase: run fob in a terminal{variable}",
                    self.dir.display()
                )
            } else {
                format!(
                    "the encrypted vault in {} is locked: run any fob command in a terminal to enter its passphrase (once per boot){variable}",
                    self.dir.display()
                )
            };
            return Err(crate::Coded::new(crate::Code::VaultLocked, message)
                .with("vault", self.dir.display().to_string())
                .into());
        };
        let passphrase = prompt(&PassphraseRequest {
            vault: self.dir.clone(),
            new,
        })?;
        if passphrase.is_empty() {
            bail!("no passphrase given");
        }
        Ok(passphrase)
    }

    fn open_file(&self, service: &str, path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        let sealed = match std::fs::read(path) {
            Ok(sealed) => sealed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let key = self.key()?;
        let aad = secret_aad(service, path)?;
        Ok(Some(open(&key, &aad, &sealed).with_context(|| {
            format!(
                "{} does not open with the vault's key: it was changed, or belongs to another key",
                path.display()
            )
        })?))
    }
}

fn check_aad() -> [u8; 7] {
    [FORMAT, 0, b'c', b'h', b'e', b'c', b'k']
}

/// Authenticate the same identity on write, read and re-key. A digest
/// has its own domain so a short key named like a digest cannot open its
/// ciphertext. Ordinary keys retain the exact format-2 associated data.
fn secret_aad(service: &str, path: &Path) -> anyhow::Result<Vec<u8>> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(SUFFIX))
        .context("invalid sealed file name")?;
    let (domain, identity) = if let Some(digest) = name.strip_prefix('~') {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid sealed key digest");
        }
        ("digest", digest.to_string())
    } else {
        ("secret", crate::files::decode_key_filename(name)?)
    };
    let mut aad = vec![FORMAT, 0];
    aad.extend_from_slice(domain.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&(service.len() as u32).to_be_bytes());
    aad.extend_from_slice(service.as_bytes());
    aad.extend_from_slice(identity.as_bytes());
    Ok(aad)
}

fn derive(passphrase: &str, salt: &[u8], iterations: NonZeroU32) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        passphrase.as_bytes(),
        &mut out,
    );
    out
}

fn aead_key(bytes: &[u8]) -> anyhow::Result<RandomizedNonceKey> {
    RandomizedNonceKey::new(&AES_256_GCM, bytes).map_err(|_| anyhow::anyhow!("not an AES-256 key"))
}

/// The key `bytes` make if they open the header's check value.
fn check(header: &Header, bytes: &[u8]) -> anyhow::Result<RandomizedNonceKey> {
    let key = aead_key(bytes)?;
    let sealed = BASE64
        .decode(&header.check)
        .context("the vault's check value is not base64")?;
    match open(&key, &check_aad(), &sealed) {
        Ok(plain) if plain == CHECK => Ok(key),
        _ => bail!("the key does not open the vault"),
    }
}

/// `[format][nonce][ciphertext and tag]`, with `aad` bound to it.
fn seal(key: &RandomizedNonceKey, aad: &[u8], plain: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut in_out = plain.to_vec();
    let nonce = key
        .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
        .map_err(|_| anyhow::anyhow!("encrypting failed"))?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + in_out.len());
    out.push(FORMAT);
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn open(key: &RandomizedNonceKey, aad: &[u8], sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    let Some((&found, rest)) = sealed.split_first() else {
        bail!("not a sealed value of format {FORMAT}");
    };
    if found != FORMAT {
        bail!("not a sealed value of format {FORMAT}");
    }
    if rest.len() < NONCE_LEN {
        bail!("too short");
    }
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce =
        Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow::anyhow!("bad nonce"))?;
    let mut in_out = ciphertext.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| anyhow::anyhow!("decrypting failed"))?;
    Ok(plain.to_vec())
}

/// The derived key kept in the kernel keyring (keyutils), which forgets it
/// on reboot. Failures only cost a passphrase prompt, so they are logged.
#[cfg(target_os = "linux")]
mod key_cache {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use keyring_core::CredentialStore;

    fn entry(id: &str) -> Option<keyring_core::Entry> {
        let store = linux_keyutils_keyring_store::Store::new()
            .map_err(|e| tracing::debug!("no kernel keyring for the vault key: {e}"))
            .ok()?;
        let store: std::sync::Arc<CredentialStore> = store;
        store.build(super::KEY_CACHE_SERVICE, id, None).ok()
    }

    pub(super) fn get(id: &str) -> Option<Vec<u8>> {
        BASE64.decode(entry(id)?.get_password().ok()?).ok()
    }

    pub(super) fn set(id: &str, key: &[u8]) {
        if let Some(entry) = entry(id)
            && let Err(e) = entry.set_password(&BASE64.encode(key))
        {
            tracing::debug!("could not keep the vault key in the kernel keyring: {e}");
        }
    }

    pub(super) fn delete(id: &str) -> bool {
        let Some(entry) = entry(id) else {
            return false;
        };
        match entry.delete_credential() {
            Ok(()) => true,
            Err(keyring_core::Error::NoEntry) => false,
            Err(e) => {
                tracing::debug!("could not clear the vault key from the kernel keyring: {e}");
                false
            }
        }
    }
}

/// No kernel keyring: the passphrase is needed by every command.
#[cfg(not(target_os = "linux"))]
mod key_cache {
    pub(super) fn get(_id: &str) -> Option<Vec<u8>> {
        None
    }

    pub(super) fn set(_id: &str, _key: &[u8]) {}

    pub(super) fn delete(_id: &str) -> bool {
        false
    }
}

/// Clears the cached derived key for the encrypted vault in `dir` from the
/// kernel keyring without a reboot. Returns `true` if a cached key was
/// removed, or `false` if none was cached.
pub fn lock(dir: &Path) -> anyhow::Result<bool> {
    let vault = Vault {
        dir: dir.to_path_buf(),
        unlock: VaultUnlock::default(),
        key: Mutex::new(None),
    };
    let header = vault.read_header()?.with_context(|| {
        format!(
            "no encrypted vault found in {} (missing {HEADER})",
            dir.display()
        )
    })?;
    let salt = BASE64
        .decode(&header.salt)
        .context("the vault's salt is not base64")?;
    Ok(key_cache::delete(&BASE64.encode(&salt)))
}

/// What opening the vault did about a re-key that stopped part-way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovered {
    /// It had not committed: the vault still takes the old passphrase.
    RolledBack,
    /// It had committed: the vault takes the new passphrase.
    RolledForward,
}

/// What [`rekey`] did.
#[derive(Debug)]
pub struct Rekeyed {
    /// How many sealed secrets were re-sealed.
    pub secrets: usize,
    /// The iteration count of the new key.
    pub iterations: u32,
    /// An interrupted re-key finished or undone before this one started.
    pub recovered: Option<Recovered>,
}

/// Re-keys the encrypted vault in `dir` with the passphrase `new_passphrase`
/// returns, a fresh random salt and the current [`ITERATIONS`] count, without
/// signing in again. The vault is unlocked first (asking for the current
/// passphrase unless its key is cached), then `new_passphrase` is asked.
///
/// Every sealed file, of every service, is opened before anything is written.
/// The new header and files are staged beside the old ones under
/// a `rekey.pending` marker and committed by renaming the header into place, with the
/// vault's lock held exclusively, so other processes neither seal with the old
/// key meanwhile nor see a mix of keys; one that stops part-way is finished
/// or undone by the next process that opens the vault.
pub fn rekey(
    dir: &Path,
    new_passphrase: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<Rekeyed> {
    let unlock = crate::Context::current().vault_unlock().clone();
    let vault = Vault {
        dir: dir.to_path_buf(),
        unlock: unlock.clone(),
        key: Mutex::new(None),
    };
    let recovered = {
        let _lock = vault.lock(true)?;
        vault.finish_rekey()?
    };
    let missing = || {
        format!(
            "no encrypted vault found in {} (missing {HEADER})",
            dir.display()
        )
    };
    let old_header = vault.read_header()?.with_context(missing)?;
    let old_key = vault.unlock_with(&old_header, None)?;
    let new_passphrase = new_passphrase()?;
    if new_passphrase.chars().count() < MIN_PASSPHRASE {
        bail!("the encrypted vault's passphrase needs at least {MIN_PASSPHRASE} characters");
    }
    let mut new_salt = [0u8; SALT_LEN];
    aws_lc_rs::rand::fill(&mut new_salt).map_err(|_| anyhow::anyhow!("no system randomness"))?;
    let iterations = NonZeroU32::new(ITERATIONS).expect("not zero");
    let new_bytes = derive(&new_passphrase, &new_salt, iterations);
    let new_key = aead_key(&new_bytes)?;
    let new_header = Header {
        format: FORMAT,
        kdf: KDF.to_string(),
        iterations: ITERATIONS,
        salt: BASE64.encode(new_salt),
        check: BASE64.encode(seal(&new_key, &check_aad(), CHECK)?),
    };

    let _lock = vault.lock(true)?;
    // Another re-key may have stopped part-way while this one asked for the
    // passphrase; it is finished or undone before the salt is compared.
    vault.finish_rekey()?;
    if vault.read_header()?.with_context(missing)?.salt != old_header.salt {
        bail!(
            "the encrypted vault in {} was re-keyed by another command meanwhile; run `fob vault passwd` again",
            dir.display()
        );
    }
    let mut files = Vec::new();
    collect_sealed_files(dir, super::SERVICE, &mut files)?;
    for service_dir in vault.sealed_dirs()?.into_iter().skip(1) {
        let encoded = service_dir
            .file_name()
            .context("a service directory without a name")?
            .to_string_lossy()
            .to_string();
        let service = crate::files::decode_key_filename(&encoded)?;
        collect_sealed_files(&service_dir, &service, &mut files)?;
    }
    let mut resealed: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(files.len());
    for (path, aad) in files {
        let sealed = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let plain = open(&old_key, &aad, &sealed).with_context(|| {
            format!(
                "{} does not open with the vault's current key; nothing was changed",
                path.display()
            )
        })?;
        resealed.push((path, seal(&new_key, &aad, &plain)?));
    }
    stage(dir, &old_header, &new_header, &resealed)?;
    commit(dir, &resealed)?;

    key_cache::delete(&old_header.salt);
    if unlock.cache_key {
        key_cache::set(&new_header.salt, &new_bytes);
    }
    Ok(Rekeyed {
        secrets: resealed.len(),
        iterations: ITERATIONS,
        recovered,
    })
}

/// Writes the marker, then the new header and every re-sealed file beside
/// the ones they replace.
fn stage(
    dir: &Path,
    old: &Header,
    header: &Header,
    resealed: &[(PathBuf, Vec<u8>)],
) -> anyhow::Result<()> {
    let mut files = Vec::with_capacity(resealed.len());
    for (path, _) in resealed {
        files.push(
            path.strip_prefix(dir)
                .with_context(|| format!("{} is outside {}", path.display(), dir.display()))?
                .to_path_buf(),
        );
    }
    let pending = Pending {
        old_salt: old.salt.clone(),
        new_salt: header.salt.clone(),
        files,
    };
    // On disk before anything is staged, so recovery always has it.
    crate::files::write_durable(&dir.join(REKEY_MARKER), serde_json::to_vec(&pending)?)?;
    crate::files::write_private(
        &dir.join(format!("{HEADER}{STAGED}")),
        serde_json::to_vec_pretty(header)?,
    )?;
    for (path, sealed) in resealed {
        crate::files::write_private(&staged(path), sealed)?;
    }
    // The marker and every staged file are on disk before the header is
    // replaced, or a power loss could leave the new header with nothing to
    // finish the re-key from.
    sync_parents(
        resealed
            .iter()
            .map(|(path, _)| path)
            .chain([&dir.join(HEADER)]),
    )
}

/// Syncs the directories `paths` are in, each once.
fn sync_parents<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> anyhow::Result<()> {
    let dirs: std::collections::BTreeSet<&Path> =
        paths.into_iter().filter_map(|path| path.parent()).collect();
    for dir in dirs {
        crate::files::sync_dir(dir)?;
    }
    Ok(())
}

/// Renames the staged header into place, which commits the re-key, then the
/// staged files, then removes the marker.
fn commit(dir: &Path, resealed: &[(PathBuf, Vec<u8>)]) -> anyhow::Result<()> {
    let header = dir.join(HEADER);
    std::fs::rename(dir.join(format!("{HEADER}{STAGED}")), &header)
        .with_context(|| format!("replacing {}", header.display()))?;
    crate::files::sync_dir(dir)?;
    for (path, _) in resealed {
        std::fs::rename(staged(path), path)
            .with_context(|| format!("replacing {}", path.display()))?;
    }
    // Every file is in place before the marker goes, which would otherwise
    // leave nothing to say that some still need renaming.
    sync_parents(resealed.iter().map(|(path, _)| path))?;
    crate::files::remove_durable(&dir.join(REKEY_MARKER))
        .with_context(|| format!("removing {}", dir.join(REKEY_MARKER).display()))?;
    Ok(())
}

fn staged(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(STAGED);
    PathBuf::from(name)
}

/// Whether `path` is there, where an error to find out is an error, not an
/// answer.
fn try_exists(path: &Path) -> anyhow::Result<bool> {
    path.try_exists()
        .with_context(|| format!("looking for {}", path.display()))
}

fn remove_if_there(path: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

fn collect_sealed_files(
    dir: &Path,
    service: &str,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> anyhow::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if entry.file_name().to_string_lossy().ends_with(SUFFIX) {
            let aad = secret_aad(service, &path)?;
            out.push((path, aad));
        }
    }
    Ok(())
}

impl CredentialStoreApi for Store {
    fn vendor(&self) -> String {
        "omnifob encrypted-file".to_string()
    }

    fn id(&self) -> String {
        self.0.dir.display().to_string()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> Result<Entry> {
        Ok(Entry::new_with_credential(Arc::new(Sealed {
            vault: self.0.clone(),
            service: service.to_string(),
            user: user.to_string(),
        })))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[derive(Debug)]
struct Sealed {
    vault: Arc<Vault>,
    service: String,
    user: String,
}

fn platform(e: anyhow::Error) -> Error {
    // A coded failure (the vault is locked) goes in as itself, so callers
    // still find its code through the keyring's error.
    match e.downcast::<crate::Coded>() {
        Ok(coded) => Error::PlatformFailure(Box::new(coded)),
        Err(e) => Error::PlatformFailure(e.into()),
    }
}

impl CredentialApi for Sealed {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        let _lock = self.vault.lock(false).map_err(platform)?;
        let key = self.vault.key().map_err(platform)?;
        let path = self.vault.file_for(&self.service, &self.user);
        let aad = secret_aad(&self.service, &path).map_err(platform)?;
        let sealed = seal(&key, &aad, secret).map_err(platform)?;
        if let Some(parent) = path.parent() {
            crate::files::create_private_dir(parent).map_err(platform)?;
        }
        crate::files::write_durable(&path, sealed).map_err(platform)
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        let _lock = self.vault.lock(false).map_err(platform)?;
        let path = self.vault.file_for(&self.service, &self.user);
        match self.vault.open_file(&self.service, &path) {
            Ok(Some(secret)) => Ok(secret),
            Ok(None) => Err(Error::NoEntry),
            Err(e) => Err(platform(e)),
        }
    }

    fn delete_credential(&self) -> Result<()> {
        let _lock = self.vault.lock(false).map_err(platform)?;
        let path = self.vault.file_for(&self.service, &self.user);
        match crate::files::remove_durable(&path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::NoEntry),
            Err(e) => Err(Error::PlatformFailure(Box::new(e))),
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

/// Creates `path` with `contents`, readable by its owner only on Unix;
/// fails with `AlreadyExists` if it is there.
fn create_new_private(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("omnifob-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch(dir)
    }

    fn unlock(passphrase: Option<&str>) -> VaultUnlock {
        VaultUnlock {
            passphrase: passphrase.map(str::to_string),
            prompt: None,
            // Tests leave the real kernel keyring alone.
            cache_key: false,
        }
    }

    fn entry(dir: &Path, passphrase: Option<&str>, key: &str) -> Entry {
        let store: Arc<keyring_core::CredentialStore> =
            Store::new(dir, unlock(passphrase)).unwrap();
        store.build("omnifob", key, None).unwrap()
    }

    #[test]
    fn the_directory_is_the_state_dirs_or_an_absolute_one() {
        let state = std::env::temp_dir().join("state");
        assert_eq!(dir("", Ok(&state)).unwrap(), state.join("encrypted"));
        let absolute = std::env::temp_dir().join("vault");
        let named = format!(":{}", absolute.display());
        assert_eq!(dir(&named, Ok(&state)).unwrap(), absolute);
        // An absolute directory needs no state directory.
        assert_eq!(
            dir(&named, Err(anyhow::anyhow!("no state directory"))).unwrap(),
            absolute
        );
        assert!(dir("", Err(anyhow::anyhow!("no state directory"))).is_err());
        for rest in [":", "x", ":relative"] {
            assert!(dir(rest, Ok(&state)).is_err(), "{rest:?}");
        }
    }

    #[test]
    fn secrets_are_sealed_and_open_only_with_the_passphrase() {
        let scratch = scratch("roundtrip");
        let dir = scratch.0.join("vault");
        let pass = "correct horse battery";
        // Nothing stored needs no passphrase.
        let locked = entry(&dir, None, "aws-sso/acme/token");
        assert!(matches!(locked.get_password(), Err(Error::NoEntry)));
        let message = locked.set_password("x").unwrap_err().to_string();
        assert!(message.contains("needs a passphrase"), "{message}");
        let short = entry(&dir, Some("short"), "k")
            .set_password("x")
            .unwrap_err();
        assert!(
            short.to_string().contains("at least 12 characters"),
            "{short}"
        );

        let token = entry(&dir, Some(pass), "aws-sso/acme/token");
        token.set_password("{\"secret\":\"s3cr3t\"}").unwrap();
        let file = dir.join("aws-sso%2Facme%2Ftoken.sealed");
        let sealed = std::fs::read(&file).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("s3cr3t"));
        let header = std::fs::read_to_string(dir.join(HEADER)).unwrap();
        assert!(header.contains("\"iterations\": 600000"), "{header}");
        assert!(header.contains("pbkdf2-hmac-sha256"), "{header}");

        // Another process: the same passphrase opens it, another does not,
        // and without one the vault is locked.
        assert_eq!(
            entry(&dir, Some(pass), "aws-sso/acme/token")
                .get_password()
                .unwrap(),
            "{\"secret\":\"s3cr3t\"}"
        );
        let wrong = entry(&dir, Some("not the passphrase"), "aws-sso/acme/token")
            .get_password()
            .unwrap_err()
            .to_string();
        assert!(wrong.contains("wrong passphrase"), "{wrong}");
        let locked = entry(&dir, None, "aws-sso/acme/token")
            .get_password()
            .unwrap_err();
        assert!(locked.to_string().contains("is locked"), "{locked}");
        assert_eq!(
            crate::classify(&anyhow::Error::from(locked)).0,
            crate::Code::VaultLocked
        );

        // A file moved to another key's name, or changed, does not open.
        std::fs::copy(&file, dir.join("aws-sso%2Fother%2Ftoken.sealed")).unwrap();
        let moved = entry(&dir, Some(pass), "aws-sso/other/token")
            .get_password()
            .unwrap_err();
        assert!(moved.to_string().contains("does not open"), "{moved}");
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        std::fs::write(&file, changed).unwrap();
        assert!(
            entry(&dir, Some(pass), "aws-sso/acme/token")
                .get_password()
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join(HEADER)), 0o600);
        }
        let token = entry(&dir, None, "aws-sso/acme/token");
        token.delete_credential().unwrap();
        assert!(matches!(token.delete_credential(), Err(Error::NoEntry)));
    }

    #[test]
    fn a_missing_header_never_starts_a_new_vault_over_sealed_secrets() {
        let scratch = scratch("no-header");
        let dir = scratch.0.join("vault");
        let pass = "correct horse battery";
        entry(&dir, Some(pass), "a").set_password("kept").unwrap();
        std::fs::remove_file(dir.join(HEADER)).unwrap();
        let refused = entry(&dir, Some(pass), "b")
            .set_password("new")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("no vault.json"), "{refused}");
        assert!(!dir.join(HEADER).exists());
        // Reading a missing key still needs nothing.
        assert!(matches!(
            entry(&dir, Some(pass), "c").get_password(),
            Err(Error::NoEntry)
        ));
    }

    #[test]
    fn an_agent_is_not_pointed_at_the_passphrase_variable() {
        let scratch = scratch("agent-hint");
        let dir = scratch.0.join("vault");
        entry(&dir, Some("correct horse battery"), "a")
            .set_password("x")
            .unwrap();
        let locked = || {
            entry(&dir, None, "a")
                .get_password()
                .unwrap_err()
                .to_string()
        };
        let person = crate::Context::builder().build();
        let message = {
            let _entered = person.enter();
            locked()
        };
        assert!(message.contains("OMNIFOB_VAULT_PASSPHRASE"), "{message}");
        let agent = crate::Context::builder()
            .agent(Some(crate::context::Agent::default()))
            .build();
        let _entered = agent.enter();
        let message = locked();
        assert!(message.contains("is locked"), "{message}");
        assert!(!message.contains("OMNIFOB_VAULT_PASSPHRASE"), "{message}");
    }

    #[test]
    fn the_prompt_is_asked_once_per_process_and_told_when_the_vault_is_new() {
        let scratch = scratch("prompt");
        let dir = scratch.0.join("vault");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        let unlock = VaultUnlock {
            passphrase: None,
            prompt: Some(Arc::new(move |request: &PassphraseRequest| {
                log.lock().unwrap().push(request.new);
                Ok("a long enough passphrase".to_string())
            })),
            cache_key: false,
        };
        let store: Arc<keyring_core::CredentialStore> = Store::new(&dir, unlock.clone()).unwrap();
        for key in ["a", "b", "c"] {
            store
                .build("omnifob", key, None)
                .unwrap()
                .set_password(key)
                .unwrap();
        }
        assert_eq!(*asked.lock().unwrap(), [true]);
        let again: Arc<keyring_core::CredentialStore> = Store::new(&dir, unlock).unwrap();
        assert_eq!(
            again
                .build("omnifob", "b", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "b"
        );
        assert_eq!(*asked.lock().unwrap(), [true, false]);
    }

    #[test]
    fn binds_format_domain_and_service_and_rejects_format_1() {
        let scratch = scratch("v2-binding");
        let dir = scratch.0.join("vault");
        let pass = "a long enough passphrase";
        let store: Arc<keyring_core::CredentialStore> =
            Store::new(&dir, unlock(Some(pass))).unwrap();

        // Distinct services with the same user key stay separate on disk and in AAD.
        store
            .build("omnifob", "shared", None)
            .unwrap()
            .set_password("from-omnifob")
            .unwrap();
        store
            .build("other-app", "shared", None)
            .unwrap()
            .set_password("from-other")
            .unwrap();
        assert_eq!(
            store
                .build("omnifob", "shared", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "from-omnifob"
        );
        assert_eq!(
            store
                .build("other-app", "shared", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "from-other"
        );

        // New vaults write format 2; check AAD is disjoint from secret AAD.
        let header: Header =
            serde_json::from_str(&std::fs::read_to_string(dir.join(HEADER)).unwrap()).unwrap();
        assert_eq!(header.format, FORMAT);
        assert_ne!(
            check_aad().as_slice(),
            secret_aad("omnifob", Path::new("check.sealed"))
                .unwrap()
                .as_slice()
        );
        // Copying the header's sealed check bytes into a secret file must fail to open.
        let check_bytes = BASE64.decode(&header.check).unwrap();
        std::fs::write(crate::files::key_file(&dir, "check", SUFFIX), &check_bytes).unwrap();
        assert!(
            store
                .build("omnifob", "check", None)
                .unwrap()
                .get_password()
                .is_err()
        );

        // Moving a sealed file from one service to another fails AAD verification.
        let other_file = dir
            .join("services")
            .join(crate::files::encode_key_filename("other-app"))
            .join(format!(
                "{}{SUFFIX}",
                crate::files::encode_key_filename("shared")
            ));
        std::fs::copy(&other_file, crate::files::key_file(&dir, "shared", SUFFIX)).unwrap();
        assert!(
            store
                .build("omnifob", "shared", None)
                .unwrap()
                .get_password()
                .is_err()
        );

        // A format 1 vault is rejected cleanly.
        let v1_dir = scratch.0.join("v1");
        std::fs::create_dir_all(&v1_dir).unwrap();
        let v1_header = Header {
            format: 1,
            kdf: KDF.to_string(),
            iterations: ITERATIONS,
            salt: BASE64.encode([7u8; SALT_LEN]),
            check: BASE64.encode(b"unused"),
        };
        std::fs::write(
            v1_dir.join(HEADER),
            serde_json::to_vec_pretty(&v1_header).unwrap(),
        )
        .unwrap();
        std::fs::write(crate::files::key_file(&v1_dir, "k1", SUFFIX), b"v1").unwrap();
        let v1: Arc<keyring_core::CredentialStore> =
            Store::new(&v1_dir, unlock(Some(pass))).unwrap();
        let err = v1
            .build("omnifob", "k1", None)
            .unwrap()
            .get_password()
            .unwrap_err()
            .to_string();
        assert!(err.contains("format this omnifob does not know"), "{err}");
    }

    #[test]
    fn long_key_aad_is_distinct_and_short_keys_keep_their_format() {
        let path = |user: &str| crate::files::key_file(Path::new("vault"), user, SUFFIX);
        let aad = |user: &str| secret_aad("svc", &path(user)).unwrap();
        assert_eq!(aad("A/b"), b"\x02\0secret\0\x00\x00\x00\x03svcA/b");
        let long = "é".repeat(300);
        let file = path(&long);
        let digest = file
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix('~')
            .unwrap();
        assert_ne!(aad(&long), aad(digest));
        assert_ne!(aad(&long), aad(&format!("{long}x")));
        assert_ne!(aad(&long), secret_aad("other", &file).unwrap());
    }

    #[test]
    fn rekey_reencrypts_all_secrets_and_invalidates_old_passphrase() {
        let scratch = scratch("rekey");
        let dir = scratch.0.join("vault");
        let old_pass = "old-passphrase-1234";
        let new_pass = "new-passphrase-5678";

        let store: Arc<keyring_core::CredentialStore> =
            Store::new(&dir, unlock(Some(old_pass))).unwrap();
        store
            .build("omnifob", "aws-sso/Acme/token", None)
            .unwrap()
            .set_password("secret-a")
            .unwrap();
        store
            .build("other-app", "Key.One", None)
            .unwrap()
            .set_password("secret-b")
            .unwrap();
        let long = format!("token/{}/{}", "Q".repeat(85), "é".repeat(300));
        for service in ["omnifob", "other-app"] {
            let entry = store.build(service, &long, None).unwrap();
            entry.set_password("secret-long").unwrap();
        }
        let old_header: Header =
            serde_json::from_str(&std::fs::read_to_string(dir.join(HEADER)).unwrap()).unwrap();

        let _guard = crate::Context::builder()
            .state_dir(scratch.0.join("state"))
            .vault_passphrase(Some(old_pass.into()))
            .vault_key_cache(false)
            .build()
            .enter();

        // Short new passphrase fails before touching disk.
        assert!(rekey(&dir, || Ok("too-short".into())).is_err());

        let rekeyed = rekey(&dir, || Ok(new_pass.into())).unwrap();
        assert_eq!(rekeyed.secrets, 4);
        assert_eq!(rekeyed.iterations, ITERATIONS);
        assert_eq!(rekeyed.recovered, None);
        assert!(!dir.join(REKEY_MARKER).exists());

        // A process that unlocked the vault before notices the new salt and
        // unlocks again, which its old passphrase fails, instead of sealing
        // a secret with the old key.
        let stale = store
            .build("omnifob", "aws-sso/Acme/token", None)
            .unwrap()
            .set_password("stale")
            .unwrap_err()
            .to_string();
        assert!(stale.contains("wrong passphrase"), "{stale}");

        let new_header: Header =
            serde_json::from_str(&std::fs::read_to_string(dir.join(HEADER)).unwrap()).unwrap();
        assert_ne!(new_header.salt, old_header.salt);
        assert_eq!(new_header.iterations, ITERATIONS);

        // Old passphrase no longer opens the vault.
        let old_store: Arc<keyring_core::CredentialStore> =
            Store::new(&dir, unlock(Some(old_pass))).unwrap();
        assert!(
            old_store
                .build("omnifob", "aws-sso/Acme/token", None)
                .unwrap()
                .get_password()
                .is_err()
        );

        // New passphrase opens every secret across default and custom services.
        let new_store: Arc<keyring_core::CredentialStore> =
            Store::new(&dir, unlock(Some(new_pass))).unwrap();
        assert_eq!(
            new_store
                .build("omnifob", "aws-sso/Acme/token", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "secret-a"
        );
        assert_eq!(
            new_store
                .build("other-app", "Key.One", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "secret-b"
        );
        for service in ["omnifob", "other-app"] {
            let entry = new_store.build(service, &long, None).unwrap();
            assert_eq!(entry.get_password().unwrap(), "secret-long");
        }
    }

    /// A vault with one secret under `old_pass`, staged for a re-key to
    /// `new_pass` as if the re-key stopped before committing; the staged
    /// files, to commit them by hand.
    const STAGED_KEY: &str = concat!(
        "aws-sso/Acme/",
        "AWSReservedSSO-AWSReservedSSO-AWSReservedSSO-AWSReservedSSO-AWSReservedSSO/token"
    );

    fn staged_rekey(dir: &Path, old_pass: &str, new_pass: &str) -> Vec<(PathBuf, Vec<u8>)> {
        entry(dir, Some(old_pass), STAGED_KEY)
            .set_password("secret")
            .unwrap();
        let salt = [7u8; SALT_LEN];
        let iterations = NonZeroU32::new(ITERATIONS).unwrap();
        let key = aead_key(&derive(new_pass, &salt, iterations)).unwrap();
        let header = Header {
            format: FORMAT,
            kdf: KDF.to_string(),
            iterations: ITERATIONS,
            salt: BASE64.encode(salt),
            check: BASE64.encode(seal(&key, &check_aad(), CHECK).unwrap()),
        };
        let path = crate::files::key_file(dir, STAGED_KEY, SUFFIX);
        let aad = secret_aad(super::super::SERVICE, &path).unwrap();
        let resealed = vec![(path, seal(&key, &aad, b"secret").unwrap())];
        let old: Header =
            serde_json::from_str(&std::fs::read_to_string(dir.join(HEADER)).unwrap()).unwrap();
        stage(dir, &old, &header, &resealed).unwrap();
        resealed
    }

    /// The staged files left in `dir`.
    fn staged_left(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(STAGED))
            .collect()
    }

    #[test]
    fn a_rekey_that_did_not_commit_is_undone_on_open() {
        let scratch = scratch("rekey-undo");
        let dir = scratch.0.join("vault");
        staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        let secret = entry(&dir, Some("old-passphrase-1234"), STAGED_KEY)
            .get_password()
            .unwrap();
        assert_eq!(secret, "secret");
        assert!(!dir.join(REKEY_MARKER).exists());
        assert_eq!(staged_left(&dir), Vec::<String>::new());
    }

    /// The staged header gone, as a rollback stopped part-way or a power
    /// loss leaves it, is no sign the re-key committed: the header in place
    /// still has the old salt, so the old passphrase still opens every secret.
    #[test]
    fn a_rekey_whose_staged_header_is_gone_is_undone() {
        let scratch = scratch("rekey-no-staged-header");
        let dir = scratch.0.join("vault");
        let resealed = staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        std::fs::remove_file(dir.join(format!("{HEADER}{STAGED}"))).unwrap();
        let secret = entry(&dir, Some("old-passphrase-1234"), STAGED_KEY).get_password();
        assert_eq!(secret.unwrap(), "secret");
        assert!(!staged(&resealed[0].0).exists());
        assert!(!dir.join(REKEY_MARKER).exists());
    }

    /// A recovery that renamed every file and stopped before the marker went
    /// is finished by the next: nothing left to rename is no error.
    #[test]
    fn a_rekey_with_every_file_in_place_is_finished() {
        let scratch = scratch("rekey-renamed");
        let dir = scratch.0.join("vault");
        let resealed = staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        std::fs::rename(dir.join(format!("{HEADER}{STAGED}")), dir.join(HEADER)).unwrap();
        std::fs::rename(staged(&resealed[0].0), &resealed[0].0).unwrap();
        let secret = entry(&dir, Some("new-passphrase-5678"), STAGED_KEY).get_password();
        assert_eq!(secret.unwrap(), "secret");
        assert!(!dir.join(REKEY_MARKER).exists());
    }

    /// A header that is neither the one replaced nor the one written, or a
    /// marker that does not say what the re-key changed, is refused, and
    /// every file stays as it was.
    #[test]
    fn a_rekey_that_cannot_be_told_apart_is_refused() {
        let scratch = scratch("rekey-ambiguous");
        let dir = scratch.0.join("vault");
        let resealed = staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        let marker = dir.join(REKEY_MARKER);
        let mut pending: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&marker).unwrap()).unwrap();
        pending["old_salt"] = "c29tZXRoaW5nIGVsc2U=".into();
        for text in [pending.to_string(), String::new()] {
            std::fs::write(&marker, &text).unwrap();
            let e = entry(&dir, Some("old-passphrase-1234"), STAGED_KEY)
                .get_password()
                .unwrap_err();
            assert!(
                e.to_string().contains("cannot be finished or undone"),
                "{e}"
            );
            assert!(marker.exists());
            assert!(staged(&resealed[0].0).exists());
            assert!(dir.join(format!("{HEADER}{STAGED}")).exists());
        }
    }

    /// A delete that waited for the lock while a re-key ran, which stopped
    /// right after it put its header in place, finishes that re-key before
    /// deleting: the delete is not undone by a recovery after it.
    #[test]
    fn a_waiting_delete_finishes_a_rekey_that_stopped_first() {
        let scratch = scratch("rekey-waiting-delete");
        let dir = scratch.0.join("vault");
        let new = "new-passphrase-5678";
        staged_rekey(&dir, "old-passphrase-1234", new);
        let marker = dir.join(REKEY_MARKER);
        let pending = std::fs::read(&marker).unwrap();
        // The re-key holds the lock; the delete arrives before its marker.
        let lock = std::fs::File::open(dir.join(LOCK)).unwrap();
        lock.lock().unwrap();
        std::fs::remove_file(&marker).unwrap();
        let target = dir.clone();
        let waiter =
            std::thread::spawn(move || entry(&target, Some(new), STAGED_KEY).delete_credential());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !waiter.is_finished(),
            "the delete did not wait for the lock"
        );
        // The re-key writes its marker, puts its header in place and stops.
        std::fs::write(&marker, pending).unwrap();
        std::fs::rename(dir.join(format!("{HEADER}{STAGED}")), dir.join(HEADER)).unwrap();
        drop(lock);
        waiter.join().unwrap().unwrap();
        assert!(!marker.exists());
        let read = entry(&dir, Some(new), STAGED_KEY).get_password();
        assert!(
            matches!(read, Err(keyring_core::Error::NoEntry)),
            "{read:?}"
        );
    }

    #[test]
    fn a_rekey_that_committed_is_finished_on_open() {
        let scratch = scratch("rekey-finish");
        let dir = scratch.0.join("vault");
        let resealed = staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        // Stopped right after the header was renamed into place.
        std::fs::rename(dir.join(format!("{HEADER}{STAGED}")), dir.join(HEADER)).unwrap();
        assert!(staged(&resealed[0].0).exists());
        let secret = entry(&dir, Some("new-passphrase-5678"), STAGED_KEY)
            .get_password()
            .unwrap();
        assert_eq!(secret, "secret");
        assert!(!dir.join(REKEY_MARKER).exists());
        assert!(!staged(&resealed[0].0).exists());
    }

    #[test]
    fn a_recovery_that_cannot_finish_is_tried_again() {
        let scratch = scratch("rekey-retry");
        let dir = scratch.0.join("vault");
        let resealed = staged_rekey(&dir, "old-passphrase-1234", "new-passphrase-5678");
        std::fs::rename(dir.join(format!("{HEADER}{STAGED}")), dir.join(HEADER)).unwrap();
        // Something in the way of the staged file's rename.
        let target = &resealed[0].0;
        std::fs::remove_file(target).unwrap();
        std::fs::create_dir(target).unwrap();
        std::fs::write(target.join("in-the-way"), "").unwrap();
        let entry = entry(&dir, Some("new-passphrase-5678"), STAGED_KEY);
        assert!(entry.get_password().is_err());
        // Nothing is lost: the marker still says the re-key needs finishing.
        assert!(dir.join(REKEY_MARKER).exists());
        assert!(staged(target).exists());
        std::fs::remove_dir_all(target).unwrap();
        assert_eq!(entry.get_password().unwrap(), "secret");
        assert!(!dir.join(REKEY_MARKER).exists());
    }

    /// Two processes writing the first secret at once make one vault: with
    /// the same passphrase both secrets are in it, with different ones the
    /// second is refused rather than starting a vault of its own.
    #[test]
    fn two_first_writers_make_one_vault() {
        let scratch = scratch("first-writers");
        let dir = scratch.0.join("vault");
        for (first, second) in [
            ("same-passphrase-1234", "same-passphrase-1234"),
            ("first-passphrase-1234", "other-passphrase-5678"),
        ] {
            let _ = std::fs::remove_dir_all(&dir);
            let start = std::sync::Barrier::new(2);
            let results: Vec<std::result::Result<(), String>> = std::thread::scope(|scope| {
                let writers = [(first, "key/one"), (second, "key/two")].map(|(pass, key)| {
                    let (start, dir) = (&start, &dir);
                    scope.spawn(move || {
                        let entry = entry(dir, Some(pass), key);
                        start.wait();
                        entry.set_password(key).map_err(|e| e.to_string())
                    })
                });
                writers.map(|w| w.join().unwrap()).into()
            });
            let names: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(HEADER))
                .collect();
            assert_eq!(names, [HEADER], "no second header, nothing staged left");
            if first == second {
                assert!(
                    results.iter().all(std::result::Result::is_ok),
                    "{results:?}"
                );
                for key in ["key/one", "key/two"] {
                    assert_eq!(entry(&dir, Some(first), key).get_password().unwrap(), key);
                }
            } else {
                let won: Vec<usize> = (0..2).filter(|&i| results[i].is_ok()).collect();
                let [winner] = won[..] else {
                    panic!("{results:?}");
                };
                let loser = 1 - winner;
                let message = results[loser].as_ref().unwrap_err();
                assert!(message.contains("wrong passphrase"), "{message}");
                let (pass, key) = [(first, "key/one"), (second, "key/two")][winner];
                assert_eq!(entry(&dir, Some(pass), key).get_password().unwrap(), key);
            }
        }
    }

    /// A reader running through a re-key sees the secret under the old
    /// passphrase, then the refusal of it, and never a file half replaced.
    #[test]
    fn a_reader_during_a_rekey_sees_one_vault_or_the_other() {
        let scratch = scratch("rekey-reader");
        let dir = scratch.0.join("vault");
        let (old_pass, new_pass) = ("old-passphrase-1234", "new-passphrase-5678");
        for i in 0..8 {
            entry(&dir, Some(old_pass), &format!("key/{i}"))
                .set_password("secret")
                .unwrap();
        }
        let _guard = crate::Context::builder()
            .state_dir(scratch.0.join("state"))
            .vault_passphrase(Some(old_pass.into()))
            .vault_key_cache(false)
            .build()
            .enter();
        let done = std::sync::atomic::AtomicBool::new(false);
        let (read, refused) = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let (mut read, mut refused) = (0, 0);
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    for i in 0..8 {
                        match entry(&dir, Some(old_pass), &format!("key/{i}")).get_password() {
                            Ok(secret) => {
                                assert_eq!(secret, "secret");
                                read += 1;
                            }
                            Err(e) => {
                                assert!(e.to_string().contains("wrong passphrase"), "{e}");
                                refused += 1;
                            }
                        }
                    }
                }
                (read, refused)
            });
            rekey(&dir, || Ok(new_pass.into())).unwrap();
            // One more round after the re-key, which must be refused.
            std::thread::sleep(std::time::Duration::from_millis(50));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap()
        });
        assert!(refused > 0, "read {read}, refused {refused}");
        for i in 0..8 {
            let secret = entry(&dir, Some(new_pass), &format!("key/{i}")).get_password();
            assert_eq!(secret.unwrap(), "secret");
        }
    }
}
