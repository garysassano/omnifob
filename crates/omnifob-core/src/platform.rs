//! Facts about the machine omnifob runs on.

use std::sync::OnceLock;

/// A command for a program of the system's that omnifob runs for itself,
/// such as `powershell.exe`, without the vault's passphrase in its
/// environment.
pub(crate) fn command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command.env_remove(crate::context::VAULT_PASSPHRASE_VAR);
    command
}

/// Whether this is Linux under WSL, where Windows programs such as
/// `powershell.exe` can be run. WSL's kernel names Microsoft in
/// `/proc/version`; checked once per process.
pub fn is_wsl() -> bool {
    static WSL: OnceLock<bool> = OnceLock::new();
    *WSL.get_or_init(|| {
        cfg!(target_os = "linux")
            && std::fs::read_to_string("/proc/version")
                .is_ok_and(|v| v.to_lowercase().contains("microsoft"))
    })
}

/// Whether WSL can start Windows programs: its interop handler is registered
/// with `binfmt_misc` (`WSLInterop`, or `WSLInterop-late` on newer WSL) and
/// enabled. Reading the entry is much faster than starting `powershell.exe`
/// to find out.
pub fn wsl_interop() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc/sys/fs/binfmt_misc") else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_string_lossy()
            .starts_with("WSLInterop")
            && std::fs::read_to_string(entry.path())
                .is_ok_and(|status| status.lines().next() == Some("enabled"))
    })
}

/// Whether an executable file named `program` is in a `PATH` directory, as
/// the shell would find it, without running it.
pub fn on_path(program: &str) -> bool {
    find_on_path(program).is_some()
}

/// Where WSL mounts `C:`: under `/mnt/`, or the `root` of `[automount]` in
/// `/etc/wsl.conf`.
pub(crate) fn wsl_c_drive() -> std::path::PathBuf {
    let conf = std::fs::read_to_string("/etc/wsl.conf").unwrap_or_default();
    std::path::PathBuf::from(automount_root(&conf).unwrap_or_else(|| "/mnt/".to_string())).join("c")
}

/// The `root` of `[automount]` in a `wsl.conf`'s text, if set.
fn automount_root(conf: &str) -> Option<String> {
    let mut in_automount = false;
    for line in conf.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_automount = section.trim().eq_ignore_ascii_case("automount");
        } else if in_automount
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("root")
        {
            let value = value.trim().trim_matches('"');
            return (!value.is_empty()).then(|| value.to_string());
        }
    }
    None
}

/// Resolves a Windows system program on WSL: first on `PATH`, then at its
/// standard path under Windows' `C:` mount (respecting `[automount] root` in
/// `/etc/wsl.conf`) when WSL interop is enabled. Sessions started outside
/// `wsl.exe` (`systemd --user` services, `sshd`, cron, or
/// `appendWindowsPath=false`) omit Windows folders from `PATH` even though WSL
/// interop still runs `.exe` binaries by full path.
pub fn wsl_windows_program(program: &str) -> Option<std::path::PathBuf> {
    if let Some(found) = find_on_path(program) {
        return Some(found);
    }
    if !(cfg!(target_os = "linux") && is_wsl() && wsl_interop()) {
        return None;
    }
    wsl_windows_fallback(&wsl_c_drive(), program)
}

fn wsl_windows_fallback(c_drive: &std::path::Path, program: &str) -> Option<std::path::PathBuf> {
    let relative: &[&str] = match program {
        "powershell.exe" => &[
            "Windows",
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe",
        ],
        "cmd.exe" => &["Windows", "System32", "cmd.exe"],
        "reg.exe" => &["Windows", "System32", "reg.exe"],
        "clip.exe" => &["Windows", "System32", "clip.exe"],
        _ => return None,
    };
    let candidate = relative
        .iter()
        .fold(c_drive.to_path_buf(), |dir, part| dir.join(part));
    is_executable(&candidate).then_some(candidate)
}

/// The executable file named `program` in the first `PATH` directory that
/// has one, as the shell would find it, without running it. Empty and
/// relative `PATH` entries, which the shell reads as the current directory,
/// are skipped, so nothing in the directory a command runs in is picked up;
/// on Windows, `PATHEXT`'s extensions are tried as `cmd.exe` tries them.
pub fn find_on_path(program: &str) -> Option<std::path::PathBuf> {
    if program.is_empty() || program.contains(['/', '\\']) {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    let names = program_names(program);
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| is_executable(candidate))
}

#[cfg(windows)]
fn program_names(program: &str) -> Vec<String> {
    if std::path::Path::new(program).extension().is_some() {
        return vec![program.to_string()];
    }
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    pathext
        .split(';')
        .filter(|ext| !ext.is_empty())
        .map(|ext| format!("{program}{}", ext.to_ascii_lowercase()))
        .collect()
}

#[cfg(not(windows))]
fn program_names(program: &str) -> Vec<String> {
    vec![program.to_string()]
}

#[cfg(unix)]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &std::path::Path) -> bool {
    path.is_file()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn system_programs_do_not_get_the_passphrase() {
        let removed = command("sh")
            .get_envs()
            .any(|(name, value)| name == crate::context::VAULT_PASSPHRASE_VAR && value.is_none());
        assert!(removed);
    }

    #[test]
    fn programs_are_found_on_path_without_running_them() {
        // `sh` is on every Unix PATH the tests run with.
        assert!(on_path("sh"));
        assert!(!on_path("omnifob-no-such-program"));
        assert!(!on_path("."));
        // A path is not a program name to look up.
        assert!(!on_path("/bin/sh"));
        assert!(!on_path("bin/sh"));
        assert!(!on_path(""));
    }

    #[test]
    fn wsl_mounts_drives_where_wsl_conf_says() {
        assert_eq!(automount_root(""), None);
        assert_eq!(
            automount_root(
                "[boot]\nroot = /x/\n[automount]\nenabled = true\nroot = \"/win/\" # drives\n"
            ),
            Some("/win/".to_string())
        );
        assert_eq!(automount_root("[automount]\nroot =\n"), None);
    }

    #[test]
    fn wsl_windows_fallback_finds_executable_system_programs() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("omnifob-wsl-prog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ps = dir.join("Windows/System32/WindowsPowerShell/v1.0/powershell.exe");
        let reg = dir.join("Windows/System32/reg.exe");
        std::fs::create_dir_all(ps.parent().unwrap()).unwrap();
        std::fs::write(&ps, "").unwrap();
        std::fs::set_permissions(&ps, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&reg, "").unwrap();
        std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(
            wsl_windows_fallback(&dir, "powershell.exe").as_deref(),
            Some(ps.as_path())
        );
        assert_eq!(wsl_windows_fallback(&dir, "reg.exe"), None);
        assert_eq!(wsl_windows_fallback(&dir, "cmd.exe"), None);
        assert_eq!(wsl_windows_fallback(&dir, "unknown.exe"), None);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
