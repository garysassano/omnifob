//! Files on disk: names derived from keychain keys, atomic writes, and the
//! private directories omnifob keeps its state in.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;

/// A file name for a key (a keychain key, a lock name, a profile id): every
/// byte outside `[a-z0-9._-]` is written as `%XX`, uppercase letters
/// included, and so are a leading or trailing `.`, so `aws-sso/Acme/token`
/// is `aws-sso%2F%41cme%2Ftoken`. Distinct keys always get distinct names,
/// also on file systems that ignore case (APFS, NTFS), and a name is never
/// empty, `.`, `..`, hidden or a Windows device name (`con`, `nul.x`, ...).
pub fn encode_key_filename(key: &str) -> String {
    if key.is_empty() {
        // `%` is otherwise always followed by two hex digits.
        return "%".to_string();
    }
    let stem = key.split('.').next().unwrap_or_default();
    let device = is_windows_device_name(stem);
    let last = key.len() - 1;
    let mut name = String::with_capacity(key.len());
    for (i, b) in key.bytes().enumerate() {
        let plain = b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.');
        let edge_dot = b == b'.' && (i == 0 || i == last);
        if plain && !edge_dot && !(device && i == 0) {
            name.push(b as char);
        } else {
            name.push_str(&format!("%{b:02X}"));
        }
    }
    name
}

/// Inverse of [`encode_key_filename`].
pub fn decode_key_filename(encoded: &str) -> anyhow::Result<String> {
    if encoded == "%" {
        return Ok(String::new());
    }
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(hex) = encoded.get(i + 1..i + 3) else {
                anyhow::bail!("malformed percent-encoding in key filename '{encoded}'");
            };
            let b = u8::from_str_radix(hex, 16).map_err(|_| {
                anyhow::anyhow!("malformed percent-encoding in key filename '{encoded}'")
            })?;
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|e| anyhow::anyhow!("key filename '{encoded}' is not UTF-8: {e}"))
}

/// Whether Windows reserves `stem` (a name up to its first `.`, ignoring
/// case) for a device, also with an extension after it.
fn is_windows_device_name(stem: &str) -> bool {
    let stem = stem.to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || ((stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// Leave room in a 255-byte component for both `.sealed` and `.rekey`.
/// Splitting a long name across directories still exceeds the total path
/// limit on macOS. A digest bounds both lengths, regardless of the key.
const KEY_LIMIT: usize = 242;
const LOCK_LIMIT: usize = 200;

/// The path of a key's file. Its name is reversible for short keys.
/// Long keys use SHA-256 with a prefix no encoded key can have.
pub fn key_file(dir: &Path, key: &str, suffix: &str) -> PathBuf {
    dir.join(format!("{}{suffix}", bounded_name(key, KEY_LIMIT)))
}

/// The name of a lock, allowing for the suffix and the lock directory.
pub fn opaque_name(key: &str) -> String {
    bounded_name(key, LOCK_LIMIT)
}

fn bounded_name(key: &str, limit: usize) -> String {
    let name = encode_key_filename(key);
    if name.len() <= limit {
        return name;
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    // `~` is in no encoded key.
    format!("~{hex}")
}

/// Creates `dir` and any missing parents readable by their owner only on
/// Unix (`0700`), and narrows `dir` to `0700` if it exists more widely
/// open. For directories omnifob owns, such as the state directory; on
/// other platforms it does nothing more than `create_dir_all`.
pub fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)
            .with_context(|| format!("reading {}", dir.display()))?
            .permissions()
            .mode();
        // Best effort: a directory someone else owns stays as it is.
        if mode & 0o077 != 0
            && let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        {
            tracing::warn!("could not make {} private: {e}", dir.display());
        }
    }
    Ok(())
}

/// Replaces `path` with `contents` through a temporary file in the same
/// directory and a rename, so a reader never sees half a file and a failed
/// write leaves the old one. An existing file keeps its permissions, a new
/// one is readable by its owner only on Unix (as botocore creates the AWS
/// config), and a symbolic link (a dotfiles manager's) stays a link: its
/// target is replaced. A missing directory is created with the default
/// permissions. For files the user owns, such as the omnifob and AWS
/// configs; omnifob's own state goes through [`write_private`].
pub fn write_atomically(path: &Path, contents: impl AsRef<[u8]>) -> anyhow::Result<()> {
    write(path, contents.as_ref(), Access::Keep)
}

/// Like [`write_atomically`], for omnifob's own state and secrets: the file
/// is readable by its owner only on Unix, from its creation and whatever it
/// was before, and its directory is made private with
/// [`create_private_dir`].
pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> anyhow::Result<()> {
    write(path, contents.as_ref(), Access::Private)
}

/// Like [`write_private`], and the file is there after a power loss too,
/// not only after the process stops: its directory is synced after the
/// rename. For what cannot be fetched again (sealed secrets, the IDs of
/// minted tokens), since it costs another disk flush, about as much as the
/// write itself; caches, history and profiles are recreated instead.
///
/// A directory the write creates lasts too: each one, and the existing one
/// it is created in, is synced, since a new entry is only as lasting as the
/// directory that holds it.
pub fn write_durable(path: &Path, contents: impl AsRef<[u8]>) -> anyhow::Result<()> {
    let dirs = dirs_to_sync(parent(path))?;
    write(path, contents.as_ref(), Access::Private)?;
    for dir in dirs {
        sync_dir(&dir)?;
    }
    Ok(())
}

/// `dir`, and while it is missing each of its parents, up to the first that
/// exists: what a write that creates `dir` has to sync, deepest first.
fn dirs_to_sync(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut dirs = vec![dir.to_path_buf()];
    let mut current = dir;
    while !current
        .try_exists()
        .with_context(|| format!("looking for {}", current.display()))?
    {
        match current.parent() {
            Some(up) if !up.as_os_str().is_empty() => {
                dirs.push(up.to_path_buf());
                current = up;
            }
            _ => break,
        }
    }
    Ok(dirs)
}

/// Removes `path` so that it stays removed after a power loss; returns
/// whether it was there. A file already gone still has its directory
/// synced: an earlier attempt may have removed it and failed to sync.
pub fn remove_durable(path: &Path) -> std::io::Result<bool> {
    let removed = match retry_busy(|| std::fs::remove_file(path)) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let dir = parent(path);
    // A missing directory never held the file.
    if removed || dir.try_exists()? {
        sync_dir(dir).map_err(std::io::Error::other)?;
    }
    Ok(removed)
}

/// Makes what was created, renamed or removed in `dir` last through a power
/// loss. On Unix that takes syncing the directory itself; a file system that
/// cannot (some network ones) is taken at its word. Windows cannot open a
/// directory for it through the standard library, and NTFS journals renames.
pub fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let synced = std::fs::File::open(dir).and_then(|d| d.sync_all());
        match synced {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
                ) =>
            {
                tracing::debug!("{} cannot be synced ({e})", dir.display());
            }
            other => other.with_context(|| format!("syncing {}", dir.display()))?,
        }
    }
    let _ = dir;
    Ok(())
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// How [`open_private`] opens a file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Open {
    /// To add lines at its end, as the audit log is.
    Append,
    /// To hold a lock on: written to never, and never truncated.
    Lock,
}

/// Opens one of omnifob's own files in place, creating it readable by its
/// owner only, and only as a regular file. A symbolic link at `path` (on
/// Windows, any reparse point) is refused without being followed, even one
/// that appears after a check, so nothing is created or appended elsewhere;
/// anything else that is not a regular file (a FIFO would block the open) is
/// refused at once. On Unix the file must be the user's own and have no other
/// name, since another hard link would be written through as well. A file
/// that others can read is then narrowed to its owner.
///
/// Only the last part of `path` is checked: its directories are trusted, as
/// the private state directory omnifob keeps these files in is.
pub fn open_private(path: &Path, how: Open) -> anyhow::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    match how {
        Open::Append => options.create(true).append(true),
        Open::Lock => options.create(true).truncate(false).write(true),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Windows opens a link or junction itself rather than what it points to,
    // so it can be refused below from the handle, not from an earlier look.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            anyhow::bail!("{} is a symbolic link; not opening it", path.display())
        }
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
            anyhow::bail!("{} is not a regular file; not opening it", path.display())
        }
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            anyhow::bail!(
                "{} is a symbolic link or another reparse point; not opening it",
                path.display()
            );
        }
    }
    if !metadata.is_file() {
        anyhow::bail!("{} is not a regular file; not opening it", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: reads the effective user id.
        if metadata.uid() != unsafe { libc::geteuid() } {
            anyhow::bail!("{} belongs to another user; not opening it", path.display());
        }
        if metadata.nlink() != 1 {
            anyhow::bail!(
                "{} has another name (a hard link); not opening it",
                path.display()
            );
        }
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o700))
                .with_context(|| format!("making {} private", path.display()))?;
        }
    }
    Ok(file)
}

/// Where a symbolic link that points at nothing yet would lead, or `path`
/// itself when it is no link.
fn dangling_target(path: &Path) -> PathBuf {
    match std::fs::read_link(path) {
        Ok(link) if link.is_absolute() => link,
        Ok(link) => path.parent().unwrap_or(Path::new("")).join(link),
        Err(_) => path.to_path_buf(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Access {
    /// An existing file's permissions, else the owner's only.
    Keep,
    /// The owner's only.
    Private,
}

fn write(path: &Path, contents: &[u8], access: Access) -> anyhow::Result<()> {
    let target = match access {
        // A private file is replaced where it is: a link left at its path
        // must not send the secret, and the directory's `0700`, elsewhere.
        Access::Private => path.to_path_buf(),
        // A user's file may be a link into their dotfiles; the file it
        // points to is replaced, the link kept, even while it dangles.
        Access::Keep => match std::fs::canonicalize(path) {
            Ok(target) => target,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => dangling_target(path),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        },
    };
    let dir = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    match access {
        Access::Keep => {
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?
        }
        Access::Private => create_private_dir(&dir)?,
    }
    target
        .file_name()
        .with_context(|| format!("{} is not a file", path.display()))?;
    // Unique within this process, and the process id across them; the file
    // is created anew, never opened through a link left in its place.
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let n = WRITES.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".omnifob-{}-{n}.tmp", std::process::id()));
    let permissions = match access {
        Access::Keep => std::fs::metadata(&target).ok().map(|m| m.permissions()),
        Access::Private => None,
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let written = (|| {
        // Before the contents on Unix, so they are never readable more widely
        // than the file they replace.
        #[cfg(unix)]
        if let Some(permissions) = &permissions {
            file.set_permissions(permissions.clone())?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        #[cfg(not(unix))]
        if let Some(permissions) = permissions {
            std::fs::set_permissions(&tmp, permissions)?;
        }
        retry_busy(|| std::fs::rename(&tmp, &target))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

/// How often a file operation that a busy file can refuse is tried. On
/// Windows, a file another process is replacing, or that an antivirus or
/// indexer holds open, can refuse to be opened or replaced for a moment
/// ("Access is denied"), so two `fob` processes writing the same state at
/// once would otherwise fail. Elsewhere such a failure is final.
const BUSY_ATTEMPTS: u32 = if cfg!(windows) { 10 } else { 1 };
const BUSY_PAUSE: Duration = Duration::from_millis(50);

/// Runs `io`, trying again on Windows while it fails with anything but
/// `NotFound`, for up to half a second. [`write_atomically`] and
/// [`write_private`] replace their file through it; use it for reads of a
/// file other processes replace.
pub fn retry_busy<T>(io: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    retry(BUSY_ATTEMPTS, BUSY_PAUSE, io)
}

fn retry<T>(
    attempts: u32,
    pause: Duration,
    mut io: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut attempt = 1;
    loop {
        match io() {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && attempt < attempts => {
                tracing::debug!("file busy ({e}); trying again");
                attempt += 1;
                std::thread::sleep(pause);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn private_opens_take_only_a_regular_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("open-private");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for how in [Open::Append, Open::Lock] {
            let file = dir.join("own");
            open_private(&file, how).unwrap();
            assert_eq!(mode(&file), 0o600);
            // Readable by others before: narrowed.
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            open_private(&file, how).unwrap();
            assert_eq!(mode(&file), 0o600);
            std::fs::remove_file(&file).unwrap();

            // A link, dangling or not, is refused and nothing is created.
            let target = dir.join("elsewhere");
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let e = open_private(&link, how).unwrap_err().to_string();
            assert!(e.contains("symbolic link"), "{e}");
            assert!(!target.exists());
            std::fs::write(&target, "kept").unwrap();
            assert!(open_private(&link, how).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
            std::fs::remove_file(&link).unwrap();
            std::fs::remove_file(&target).unwrap();

            // A FIFO without a reader is refused at once instead of blocking.
            let fifo = dir.join("fifo");
            let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: a NUL-terminated path this test owns.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            let e = open_private(&fifo, how).unwrap_err().to_string();
            assert!(e.contains("not a regular file"), "{e}");
            std::fs::remove_file(&fifo).unwrap();

            let sub = dir.join("sub");
            std::fs::create_dir(&sub).unwrap();
            assert!(open_private(&sub, how).is_err());
            std::fs::remove_dir(&sub).unwrap();

            // A hard link would be written through under its other name too.
            let original = dir.join("original");
            std::fs::write(&original, "kept").unwrap();
            std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o644)).unwrap();
            let hard = dir.join("hard");
            std::fs::hard_link(&original, &hard).unwrap();
            let e = open_private(&hard, how).unwrap_err().to_string();
            assert!(e.contains("hard link"), "{e}");
            assert_eq!(mode(&original), 0o644, "changed through the link");
            std::fs::remove_file(&hard).unwrap();
            std::fs::remove_file(&original).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn durable_writes_and_removals() {
        let dir = scratch("durable");
        let file = dir.join("catalog.json");
        write_durable(&file, "one").unwrap();
        write_durable(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        assert_eq!(entries(&dir), ["catalog.json"]);
        assert!(remove_durable(&file).unwrap());
        assert!(!remove_durable(&file).unwrap());
        assert!(!remove_durable(&dir.join("missing/catalog.json")).unwrap());
        sync_dir(&dir).unwrap();

        // A first write syncs each directory it creates, and the one they
        // are created in.
        let deep = dir.join("a/b/c");
        assert_eq!(
            dirs_to_sync(&deep).unwrap(),
            [deep.clone(), dir.join("a/b"), dir.join("a"), dir.clone()]
        );
        write_durable(&deep.join("catalog.json"), "one").unwrap();
        assert_eq!(dirs_to_sync(&deep).unwrap(), std::slice::from_ref(&deep));
        // Only Unix syncs a directory; elsewhere there is nothing to fail.
        #[cfg(unix)]
        assert!(sync_dir(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Windows opens the link itself, and the handle says it is one, so it
    /// is refused and nothing is written to what it points to.
    #[cfg(windows)]
    #[test]
    fn private_opens_refuse_a_windows_link() {
        let dir = scratch("open-private-windows");
        let target = dir.join("elsewhere");
        std::fs::write(&target, "kept").unwrap();
        let link = dir.join("link");
        // Creating a link takes a privilege or Developer Mode.
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            for how in [Open::Append, Open::Lock] {
                let e = open_private(&link, how).unwrap_err().to_string();
                assert!(e.contains("reparse point"), "{e}");
            }
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        }
        let own = dir.join("own");
        open_private(&own, Open::Append).unwrap();
        open_private(&own, Open::Lock).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A fresh directory under the system's temporary directory.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnifob-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn key_file_names_are_distinct_and_safe() {
        assert_eq!(
            encode_key_filename("aws-sso/acme/token"),
            "aws-sso%2Facme%2Ftoken"
        );
        assert_eq!(encode_key_filename("a-b_c.d"), "a-b_c.d");
        // `_` once stood for every other character, so these shared a file.
        assert_ne!(
            encode_key_filename("a/b_c/d"),
            encode_key_filename("a/b/c_d")
        );
        assert_eq!(encode_key_filename("a b%"), "a%20b%25");
        assert_eq!(encode_key_filename("é"), "%C3%A9");
        assert_eq!(encode_key_filename("."), "%2E");
        assert_eq!(encode_key_filename(".."), "%2E%2E");
        assert_eq!(encode_key_filename(".hidden"), "%2Ehidden");
        assert_eq!(encode_key_filename("x.y."), "x.y%2E");
        assert_eq!(encode_key_filename(""), "%");
        // Case-insensitive file systems would give these one file.
        assert_eq!(encode_key_filename("Acme"), "%41cme");
        assert_ne!(
            encode_key_filename("Acme").to_lowercase(),
            encode_key_filename("acme").to_lowercase()
        );
        // Windows device names, with or without an extension.
        assert_eq!(encode_key_filename("con"), "%63on");
        assert_eq!(encode_key_filename("nul.sealed"), "%6Eul.sealed");
        assert_eq!(encode_key_filename("com1"), "%63om1");
        assert_eq!(encode_key_filename("console"), "console");
        assert_eq!(encode_key_filename("com"), "com");
    }

    /// Even an arbitrarily long key gets one bounded, distinct component.
    #[test]
    fn long_keys_get_bounded_distinct_files() {
        let dir = scratch("long-keys");
        let long = "AWSReservedSSO-".repeat(5);
        let keys = [
            "short".to_string(),
            format!("credentials/acme/prod/{}", "A".repeat(64)),
            format!("credentials/acme/{long}/{long}"),
            format!("credentials/acme/{long}/{long}x"),
            format!("credentials/acme/{long}/{}", long.to_lowercase()),
            format!("aws-sso/{}/token", "Q".repeat(85)),
            "a".repeat(KEY_LIMIT),
            "a".repeat(KEY_LIMIT + 1),
            format!("{}con", "a".repeat(LOCK_LIMIT * 2)),
            format!("{}..", "a".repeat(LOCK_LIMIT * 2)),
            "é".repeat(300),
        ];
        for suffix in ["", ".sealed"] {
            let mut seen = std::collections::BTreeSet::new();
            for key in &keys {
                let path = key_file(&dir, key, suffix);
                write_private(&path, key).unwrap();
                assert_eq!(std::fs::read_to_string(&path).unwrap(), *key);
                let shown = path
                    .strip_prefix(&dir)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                assert!(seen.insert(shown.to_lowercase()), "{shown}");
                assert_eq!(path.parent(), Some(dir.as_path()));
                assert!(shown.len() + ".rekey".len() <= 255);
                let name = shown.strip_suffix(suffix).unwrap();
                assert!(!is_windows_device_name(name));
                if encode_key_filename(key).len() <= KEY_LIMIT {
                    assert_eq!(decode_key_filename(name).unwrap(), *key);
                } else {
                    assert!(name.starts_with('~') && name.len() == 65);
                }
            }
        }

        let names: Vec<String> = keys.iter().map(|k| opaque_name(k)).collect();
        assert_eq!(names[0], "short");
        assert!(names.iter().all(|n| n.len() <= LOCK_LIMIT));
        assert!(names[2] != names[3] && names[2] != names[4]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn busy_files_are_tried_again_but_missing_ones_are_not() {
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let mut calls = 0;
        let result = retry(3, Duration::ZERO, || {
            calls += 1;
            if calls < 3 { Err(denied()) } else { Ok(calls) }
        });
        assert_eq!(result.unwrap(), 3);

        let mut calls = 0;
        let result: std::io::Result<()> = retry(3, Duration::ZERO, || {
            calls += 1;
            Err(denied())
        });
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(calls, 3);

        let mut calls = 0;
        let result: std::io::Result<()> = retry(3, Duration::ZERO, || {
            calls += 1;
            Err(std::io::ErrorKind::NotFound.into())
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn atomic_writes_replace_the_file_and_leave_nothing_behind() {
        let dir = scratch("atomic");
        let path = dir.join("aws").join("config");
        write_atomically(&path, "first\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\n");
        write_atomically(&path, "second\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second\n");
        write_private(&path, b"third\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "third\n");
        assert_eq!(entries(&dir.join("aws")), ["config"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Unix only: on Windows eight threads replacing one file can keep it
    // busy for longer than the writer's retries wait, which would make this
    // test flaky.
    #[cfg(unix)]
    #[test]
    fn concurrent_writes_never_share_a_temporary_file() {
        let dir = scratch("concurrent");
        let path = dir.join("state.json");
        std::thread::scope(|s| {
            for t in 0..8 {
                let path = &path;
                s.spawn(move || {
                    for i in 0..25 {
                        write_private(path, format!("{t}-{i}")).unwrap();
                    }
                });
            }
        });
        let last = std::fs::read_to_string(&path).unwrap();
        assert!(last.ends_with("-24"), "{last}");
        assert_eq!(entries(&dir), ["state.json"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writes_keep_permissions_and_symbolic_links() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("atomic-unix");
        let real = dir.join("dotfiles-config");
        std::fs::write(&real, "old\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.join("config");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        write_atomically(&link, "new\n").unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new\n");
        assert_eq!(mode(&real), 0o640);
        assert_eq!(entries(&dir), ["config", "dotfiles-config"]);

        // A new file is the owner's only.
        let fresh = dir.join("fresh");
        write_atomically(&fresh, "x\n").unwrap();
        assert_eq!(mode(&fresh), 0o600);

        // A link to a file not written yet creates that file.
        let later = dir.join("later");
        std::os::unix::fs::symlink("not-yet", &later).unwrap();
        write_atomically(&later, "y\n").unwrap();
        assert!(
            std::fs::symlink_metadata(&later)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(dir.join("not-yet")).unwrap(), "y\n");

        // A private file replaces a link at its path instead of following it.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "keep\n").unwrap();
        let secret = dir.join("secret");
        std::os::unix::fs::symlink(&elsewhere, &secret).unwrap();
        write_private(&secret, "s").unwrap();
        assert!(
            !std::fs::symlink_metadata(&secret)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_writes_make_the_file_and_its_directory_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("private");

        // A new directory, and the missing ones above it, are private.
        let path = root.join("state").join("vault").join("key.dpapi");
        write_private(&path, "sealed").unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&root.join("state")), 0o700);
        assert_eq!(mode(&root.join("state").join("vault")), 0o700);

        // A file and directory left readable by others are narrowed.
        let wide = root.join("wide");
        std::fs::create_dir(&wide).unwrap();
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = wide.join("profiles.json");
        std::fs::write(&file, "{}").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&file, "{\"a\":1}").unwrap();
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&wide), 0o700);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{\"a\":1}");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
