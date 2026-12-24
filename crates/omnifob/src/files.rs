//! Files fob writes outside its state directory: the omnifob config and the
//! AWS config. They are replaced with
//! [`omnifob_core::files::write_atomically`], which keeps a file's
//! permissions and symbolic links.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use omnifob_core::{Code, Coded, Config, paths, store};

pub(crate) use omnifob_core::files::write_atomically;

/// How long to wait for another command to edit the same file.
const EDIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// An edit of a file the user also edits: it is read, changed and written
/// back with other fob commands kept out, and not written at all when
/// something else changed it meanwhile.
pub(crate) struct FileEdit {
    path: PathBuf,
    /// The file as it was read; `None` when there is none.
    text: Option<String>,
    _lock: store::Lock,
}

impl FileEdit {
    pub(crate) fn open(path: PathBuf) -> anyhow::Result<Self> {
        let Some(lock) = store::try_lock_blocking("edit", EDIT_TIMEOUT)? else {
            return Err(Coded::new(
                Code::Busy,
                format!("another command is editing {}; try again", path.display()),
            )
            .into());
        };
        let text = read(&path)?;
        Ok(Self {
            path,
            text,
            _lock: lock,
        })
    }

    /// The config in use.
    pub(crate) fn config() -> anyhow::Result<Self> {
        Self::open(paths::config_file()?)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The text to change, empty when there is no file.
    pub(crate) fn text(&self) -> &str {
        self.text.as_deref().unwrap_or_default()
    }

    pub(crate) fn save(self, text: &str) -> anyhow::Result<()> {
        if read(&self.path)? != self.text {
            bail!(
                "{} changed while fob was editing it; nothing was written, so run this again",
                self.path.display()
            );
        }
        write_atomically(&self.path, text)
    }

    /// [`Self::save`] for the config, which must be a valid one.
    pub(crate) fn save_config(self, text: &str) -> anyhow::Result<Config> {
        let config = Config::parse(text)
            .context("the result would not be a valid config; nothing was written")?;
        self.save(text)?;
        Ok(config)
    }
}

fn read(path: &Path) -> anyhow::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

pub(crate) fn aws_config_file(
    file: Option<std::path::PathBuf>,
) -> anyhow::Result<std::path::PathBuf> {
    file.or_else(|| std::env::var_os("AWS_CONFIG_FILE").map(Into::into))
        .or_else(|| std::env::home_dir().map(|h| h.join(".aws/config")))
        .context("cannot find the AWS config file; pass --file")
}

/// Says so when the AWS config still has profiles exported for
/// `integration`, which has gone or has another name now.
pub(crate) fn warn_of_exported(integration: &str) {
    let Ok(path) = aws_config_file(None) else {
        return;
    };
    if std::fs::read_to_string(&path)
        .is_ok_and(|text| text.contains(&format!(" creds {integration}/")))
    {
        eprintln!(
            "fob: {} still has profiles for '{integration}'; run `fob export aws-config --write` to update them",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edit_never_replaces_what_changed_meanwhile() {
        let dir = std::env::temp_dir().join(format!("omnifob-edit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _cx = omnifob_core::Context::builder()
            .state_dir(dir.join("state"))
            .build()
            .enter();
        let path = dir.join("config.toml");
        let text = || std::fs::read_to_string(&path).unwrap();

        let edit = FileEdit::open(path.clone()).unwrap();
        assert_eq!(edit.text(), "");
        edit.save("# one\n").unwrap();
        assert_eq!(text(), "# one\n");

        let edit = FileEdit::open(path.clone()).unwrap();
        std::fs::write(&path, "# by hand\n").unwrap();
        let err = edit.save("# two\n").unwrap_err().to_string();
        assert!(err.contains("changed while fob was editing it"), "{err}");
        assert_eq!(text(), "# by hand\n");

        let edit = FileEdit::open(path.clone()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(edit.save("# two\n").is_err());
        assert!(!path.exists());

        let edit = FileEdit::open(path.clone()).unwrap();
        assert!(edit.save_config("[integrations").is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
