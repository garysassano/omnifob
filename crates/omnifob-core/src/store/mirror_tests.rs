//! The keychain and its Windows DPAPI copy on WSL, with both failing on
//! purpose: a scripted keychain that fails the calls it is told to, and a
//! shell script standing in for `powershell.exe`. After each outcome the
//! value read, before and after a restart empties the keychain, must be the
//! latest one written, or nothing: never one a later write replaced.

use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keyring_core::api::{CredentialApi, CredentialStoreApi};
use keyring_core::{Credential, CredentialStore, Entry, Error, Result};

use super::wsl::tests::{FAKE_DPAPI, SEALING_OFF};
use super::{Keychain, SERVICE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Set,
    Get,
    Delete,
}

type Failures = Arc<Mutex<Vec<(Op, fn() -> Error)>>>;

/// The mock store, failing each queued operation once, in order.
#[derive(Debug)]
struct Scripted {
    inner: Arc<keyring_core::mock::Store>,
    failures: Failures,
}

#[derive(Debug)]
struct ScriptedCred {
    inner: Entry,
    failures: Failures,
}

impl ScriptedCred {
    fn check(&self, op: Op) -> Result<()> {
        let mut failures = self.failures.lock().unwrap();
        match failures.first() {
            Some(&(next, error)) if next == op => {
                failures.remove(0);
                Err(error())
            }
            _ => Ok(()),
        }
    }
}

impl CredentialApi for ScriptedCred {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        self.check(Op::Set)?;
        self.inner.set_secret(secret)
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        self.check(Op::Get)?;
        self.inner.get_secret()
    }

    fn delete_credential(&self) -> Result<()> {
        self.check(Op::Delete)?;
        self.inner.delete_credential()
    }

    fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.inner.get_specifiers()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl CredentialStoreApi for Scripted {
    fn vendor(&self) -> String {
        "scripted mock".to_string()
    }

    fn id(&self) -> String {
        self.inner.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&HashMap<&str, &str>>,
    ) -> Result<Entry> {
        Ok(Entry::new_with_credential(Arc::new(ScriptedCred {
            inner: self.inner.build(service, user, modifiers)?,
            failures: self.failures.clone(),
        })))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A store, its state directory and the stand-in for `powershell.exe`,
/// entered on this thread for the test's length.
struct Setup {
    dir: PathBuf,
    inner: Arc<keyring_core::mock::Store>,
    failures: Failures,
    _cx: crate::context::Entered,
}

const KEY: &str = "github/work/token";

impl Setup {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("omnifob-mirror-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Seals by passing the base64 through, so the files hold what was
        // written; fails a call while `fail-protect` or `fail-unprotect`
        // exists, and counts the calls that ran.
        let fake = dir.join("powershell.sh");
        std::fs::write(
            &fake,
            format!(
                "case \"$4\" in *Unprotect*) op=unprotect ;; *) op=protect ;; esac\n\
                 if [ -e '{0}/fail-'$op ]; then echo failed >&2; exit 1; fi\n\
                 echo $op >> '{0}/calls'\n\
                 cat\n",
                dir.display()
            ),
        )
        .unwrap();
        FAKE_DPAPI.set(Some(fake));
        let inner = keyring_core::mock::Store::new().unwrap();
        let failures = Failures::default();
        let store: Arc<CredentialStore> = Arc::new(Scripted {
            inner: inner.clone(),
            failures: failures.clone(),
        });
        let cx = crate::Context::builder()
            .state_dir(dir.join("state"))
            .keychain(Keychain::Custom {
                name: "scripted".to_string(),
                store,
            })
            .build()
            .enter();
        Self {
            dir,
            inner,
            failures,
            _cx: cx,
        }
    }

    fn fail(&self, op: Op, error: fn() -> Error) {
        self.failures.lock().unwrap().push((op, error));
    }

    fn fail_dpapi(&self, op: &str, on: bool) {
        let marker = self.dir.join(format!("fail-{op}"));
        if on {
            std::fs::write(marker, "").unwrap();
        } else {
            let _ = std::fs::remove_file(marker);
        }
    }

    /// What the keychain holds, bypassing the script and the DPAPI copy.
    fn in_keychain(&self) -> Option<String> {
        let entry = self.inner.build(SERVICE, KEY, None).unwrap();
        match entry.get_password() {
            Ok(json) => Some(serde_json::from_str(&json).unwrap()),
            Err(Error::NoEntry) => None,
            Err(e) => panic!("{e}"),
        }
    }

    /// What the DPAPI copy holds.
    fn sealed(&self) -> Option<String> {
        use base64::Engine;
        let file = crate::files::key_file(&self.dir.join("state/vault"), KEY, ".dpapi");
        let sealed = std::fs::read_to_string(file).ok()?;
        let json = base64::engine::general_purpose::STANDARD
            .decode(sealed.trim())
            .unwrap();
        Some(serde_json::from_slice(&json).unwrap())
    }

    /// What a restart leaves: the kernel keyring is empty.
    fn restart(&self) {
        let entry = self.inner.build(SERVICE, KEY, None).unwrap();
        match entry.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => {}
            Err(e) => panic!("{e}"),
        }
    }

    fn vault_dir(&self) -> PathBuf {
        self.dir.join("state/vault")
    }

    /// Makes each unsealing note `started`, then wait for `resume`.
    fn pause_unsealing(&self) {
        let fake = self.dir.join("powershell.sh");
        let script = std::fs::read_to_string(&fake).unwrap().replace(
            "cat\n",
            &format!(
                "if [ $op = unprotect ]; then touch '{0}/started'; \
                 while [ ! -e '{0}/resume' ]; do sleep 0.01; done; fi\ncat\n",
                self.dir.display()
            ),
        );
        std::fs::write(fake, script).unwrap();
    }

    fn wait_for(&self, file: &str) {
        let started = std::time::Instant::now();
        while !self.dir.join(file).exists() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "no {file}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        FAKE_DPAPI.set(None);
        SEALING_OFF.set(false);
        set_mode(&self.vault_dir(), 0o700);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn set_mode(dir: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
}

fn get() -> anyhow::Result<Option<String>> {
    super::get::<String>(KEY)
}

fn set(value: &str) -> anyhow::Result<()> {
    super::set(KEY, &value.to_string())
}

/// Whether permissions hold for this user: root writes anywhere.
fn permissions_apply() -> bool {
    // SAFETY: reads the effective user id.
    unsafe { libc::geteuid() != 0 }
}

#[test]
fn a_restart_restores_the_sealed_copy() {
    let t = Setup::new("restart");
    set("v1").unwrap();
    assert_eq!(
        (t.in_keychain(), t.sealed()),
        (Some("v1".into()), Some("v1".into()))
    );
    t.restart();
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
    // Put back into the keychain, so the next read needs no DPAPI.
    assert_eq!(t.in_keychain().as_deref(), Some("v1"));
    // Cached credentials are never sealed.
    super::set("credentials/a/b/c", &"x").unwrap();
    assert!(!t.vault_dir().join("credentials%2Fa%2Fb%2Fc.dpapi").exists());
}

#[test]
fn a_failed_seal_leaves_no_older_copy() {
    let t = Setup::new("seal");
    set("v1").unwrap();
    t.fail_dpapi("protect", true);
    let e = set("v2").unwrap_err();
    assert!(format!("{e:#}").contains("until WSL restarts"), "{e:#}");
    // The keychain has the new value, and only it.
    assert_eq!(get().unwrap().as_deref(), Some("v2"));
    assert_eq!(t.sealed(), None);
    t.restart();
    assert_eq!(get().unwrap(), None);
    // Sealing works again with the next write.
    t.fail_dpapi("protect", false);
    set("v3").unwrap();
    t.restart();
    assert_eq!(get().unwrap().as_deref(), Some("v3"));
}

#[test]
fn a_failed_keychain_write_leaves_no_older_copy() {
    let t = Setup::new("write");
    set("v1").unwrap();
    t.fail(Op::Set, || Error::PlatformFailure("refused".into()));
    assert!(set("v2").is_err());
    // As if the process had stopped between the two writes: the keychain
    // still has the older value until a restart, which asks to sign in.
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
    t.restart();
    assert_eq!(get().unwrap(), None);
}

#[test]
fn a_sealed_copy_that_cannot_be_removed_stops_the_write() {
    if !permissions_apply() {
        return;
    }
    let t = Setup::new("unremovable");
    set("v1").unwrap();
    set_mode(&t.vault_dir(), 0o500);
    assert!(set("v2").is_err());
    set_mode(&t.vault_dir(), 0o700);
    // Nothing changed: both copies have the older value.
    assert_eq!(
        (t.in_keychain(), t.sealed()),
        (Some("v1".into()), Some("v1".into()))
    );
}

#[test]
fn a_failed_delete_keeps_the_value_readable() {
    let t = Setup::new("delete");
    set("v1").unwrap();
    // The keychain refuses: the value stays readable, but its copy went
    // first, so a restart cannot bring back a value being deleted.
    t.fail(Op::Delete, || Error::PlatformFailure("refused".into()));
    assert!(super::delete(KEY).is_err());
    assert_eq!((t.in_keychain(), t.sealed()), (Some("v1".into()), None));
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
    set("v1").unwrap();
    if permissions_apply() {
        // The sealed copy cannot go: the value is still there, after a
        // restart too, and the error said so.
        set_mode(&t.vault_dir(), 0o500);
        assert!(super::delete(KEY).is_err());
        set_mode(&t.vault_dir(), 0o700);
        assert_eq!(get().unwrap().as_deref(), Some("v1"));
        t.restart();
        assert_eq!(get().unwrap().as_deref(), Some("v1"));
    }
    assert!(super::delete(KEY).unwrap());
    assert_eq!(get().unwrap(), None);
    t.restart();
    assert_eq!(get().unwrap(), None);
    assert!(!super::delete(KEY).unwrap());
}

#[test]
fn a_failed_unseal_is_an_error_not_a_missing_value() {
    let t = Setup::new("unseal");
    set("v1").unwrap();
    t.restart();
    t.fail_dpapi("unprotect", true);
    // "Absent" would ask to sign in and overwrite a sign-in that is there.
    assert!(get().is_err());
    t.fail_dpapi("unprotect", false);
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
}

#[test]
fn a_failed_restore_still_returns_the_value() {
    let t = Setup::new("restore");
    set("v1").unwrap();
    t.restart();
    t.fail(Op::Set, || Error::PlatformFailure("refused".into()));
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
    assert_eq!(t.in_keychain(), None);
    // The next read tries again.
    assert_eq!(get().unwrap().as_deref(), Some("v1"));
    assert_eq!(t.in_keychain().as_deref(), Some("v1"));
}

#[cfg(target_os = "linux")]
fn quota() -> Error {
    Error::PlatformFailure(linux_keyutils::KeyError::QuotaExceeded.into())
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_keyring_keeps_the_value_in_dpapi_alone() {
    let t = Setup::new("full");
    set("v1").unwrap();
    t.fail(Op::Set, quota);
    set("v2").unwrap();
    // The older value left the keychain, so it cannot shadow the new one.
    assert_eq!((t.in_keychain(), t.sealed()), (None, Some("v2".into())));
    assert_eq!(get().unwrap().as_deref(), Some("v2"));
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_keyring_whose_older_value_stays_refuses_the_write() {
    let t = Setup::new("full-stuck");
    set("v1").unwrap();
    t.fail(Op::Set, quota);
    t.fail(Op::Delete, || Error::PlatformFailure("refused".into()));
    let e = set("v2").unwrap_err();
    assert!(format!("{e:#}").contains("could not be removed"), "{e:#}");
    // Never v2 in DPAPI behind a v1 that reads first.
    assert_eq!((t.in_keychain(), t.sealed()), (Some("v1".into()), None));
    t.restart();
    assert_eq!(get().unwrap(), None);
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_keyring_and_a_failed_seal_say_the_value_is_lost() {
    let t = Setup::new("full-seal");
    set("v1").unwrap();
    t.fail(Op::Set, quota);
    t.fail_dpapi("protect", true);
    let e = set("v2").unwrap_err();
    assert!(format!("{e:#}").contains("could not keep"), "{e:#}");
    assert_eq!((t.in_keychain(), t.sealed()), (None, None));
    assert_eq!(get().unwrap(), None);
}

/// Turned off, or with Windows out of reach, sealing writes no copy, but
/// the copy of a value a later write replaced or removed still goes: once
/// sealing is back, a restart cannot bring it back.
#[test]
fn a_copy_goes_even_while_sealing_is_off() {
    let t = Setup::new("sealing-off");
    for later in ["set", "delete"] {
        set("first").unwrap();
        assert_eq!(t.sealed().as_deref(), Some("first"));
        SEALING_OFF.set(true);
        if later == "set" {
            set("second").unwrap();
        } else {
            assert!(super::delete(KEY).unwrap());
        }
        assert_eq!(t.sealed(), None, "{later}");
        t.restart();
        SEALING_OFF.set(false);
        assert_eq!(get().unwrap(), None, "{later}");
    }
}

/// A restore slow to unseal holds the key, so a `set` or `delete` meanwhile
/// waits for it, and what it wrote is what stays: the older copy never
/// replaces it.
#[test]
fn a_slow_restore_cannot_undo_a_later_write() {
    for later in ["set", "delete"] {
        let t = Setup::new(&format!("slow-restore-{later}"));
        set("first").unwrap();
        t.restart();
        t.pause_unsealing();
        let cx = crate::Context::current();
        let fake = FAKE_DPAPI.with_borrow(Clone::clone);
        std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let _cx = cx.enter();
                FAKE_DPAPI.set(fake.clone());
                get().unwrap()
            });
            t.wait_for("started");
            let writer = s.spawn(|| {
                let _cx = cx.enter();
                FAKE_DPAPI.set(fake.clone());
                if later == "set" {
                    set("second").unwrap();
                } else {
                    super::delete(KEY).unwrap();
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(
                !writer.is_finished(),
                "the {later} did not wait for the restore"
            );
            std::fs::write(t.dir.join("resume"), "").unwrap();
            assert_eq!(reader.join().unwrap().as_deref(), Some("first"));
            writer.join().unwrap();
        });
        let expected = (later == "set").then_some("second");
        assert_eq!(get().unwrap().as_deref(), expected, "{later}");
        t.restart();
        assert_eq!(get().unwrap().as_deref(), expected, "{later}");
    }
}

/// A DPAPI failure says it failed, not what `powershell.exe` printed.
#[test]
fn a_dpapi_failure_keeps_what_it_printed_out() {
    let t = Setup::new("dpapi-error");
    std::fs::write(
        t.dir.join("powershell.sh"),
        "echo SYNTHETIC_PRIVATE_TEXT; echo SYNTHETIC_PRIVATE_TEXT >&2; exit 1\n",
    )
    .unwrap();
    let error = set("first").unwrap_err();
    assert!(
        !format!("{error:#?}").contains("SYNTHETIC_PRIVATE_TEXT"),
        "{error:#?}"
    );
}

/// When a sealed copy is on disk after a restart and Windows interop is
/// unreachable, reading says the DPAPI vault is unreachable instead of
/// reporting the integration as signed out.
#[test]
fn a_sealed_copy_reports_when_windows_is_unreachable() {
    let t = Setup::new("unreachable-dpapi");
    set("first").unwrap();
    t.restart();
    SEALING_OFF.set(true);

    let err = get().unwrap_err();
    assert!(
        format!("{err:#}").contains("WSL Windows DPAPI vault"),
        "{err:#}"
    );
    let desc = super::description().unwrap();
    assert!(desc.contains("unreachable in this session"), "{desc}");

    // Turning DPAPI off explicitly (`OMNIFOB_WSL_DPAPI=0`) treats the sealed
    // copy as absent rather than an error.
    let _off = crate::Context::builder()
        .state_dir(t.dir.clone())
        .keychain(Keychain::Custom {
            name: "scripted".to_string(),
            store: Arc::new(Scripted {
                inner: t.inner.clone(),
                failures: t.failures.clone(),
            }),
        })
        .wsl_dpapi(false)
        .build()
        .enter();
    assert_eq!(get().unwrap(), None);
}
