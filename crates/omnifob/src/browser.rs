//! Opening sign-in and console URLs in the browser an integration names.

use std::process::{Command, Stdio};

use anyhow::Context;
use omnifob_core::config::{DefaultConsole, check_web_url, default_console};
use omnifob_core::{Config, Profile};

/// Opens `url` in the browser that integration `name` names in `[browsers]`,
/// or in the system's default browser.
pub(crate) fn open(config: &Config, name: &str, url: &str) -> anyhow::Result<()> {
    check_web_url(url)?;
    match config.browser_for(name)? {
        Some(browser) => run(browser.command_for(url)?),
        None => open_default(url),
    }
}

/// Opens `url`, the console of `profile`, in its integration's browser,
/// isolated from other profiles' consoles as that browser's `isolate` says,
/// or in the system's default browser, isolated where fob can.
pub(crate) fn open_console(config: &Config, profile: &Profile, url: &str) -> anyhow::Result<()> {
    check_web_url(url)?;
    if !omnifob_core::providers::console_signs_in(config, profile) {
        return open(config, &profile.integration, url);
    }
    match config.browser_for(&profile.integration)? {
        Some(browser) => run(browser.console_command_for(url, profile)?),
        None => open_default_console(profile, url),
    }
}

/// Opens an AWS console in the system's default browser, kept apart from
/// other profiles' consoles when fob recognises the browser and can, and
/// through the opener otherwise, with a hint when one would help.
fn open_default_console(profile: &Profile, url: &str) -> anyhow::Result<()> {
    match default_console() {
        DefaultConsole::Apart(browser) => match browser.console_command_for(url, profile) {
            Ok(command) => return run(command),
            Err(e) => tracing::debug!("{e:#}; opening the console through the opener"),
        },
        DefaultConsole::Shared { hint: Some(hint) } => eprintln!("fob: {hint}"),
        DefaultConsole::Shared { hint: None } => {}
    }
    open_default(url)
}

/// Opens `url` in the system's default browser without waiting for it. On
/// WSL without a Linux opener (`wslview`, `xdg-open`), Windows' default
/// browser opens it through PowerShell's `Start-Process`, as `wslview`
/// does.
fn open_default(url: &str) -> anyhow::Result<()> {
    check_web_url(url)?;
    match open::that_detached(url) {
        Ok(()) => Ok(()),
        Err(e) if omnifob_core::platform::is_wsl() && omnifob_core::platform::wsl_interop() => {
            tracing::debug!("no Linux browser opener ({e}); trying powershell.exe");
            run(windows_start(url))
        }
        Err(e) => Err(e.into()),
    }
}

/// The command that opens `url` in Windows' default browser from WSL. The
/// URL is carried as base64 and decoded inside PowerShell, and the script
/// itself goes via `-EncodedCommand` (UTF-16LE), so neither a command-line
/// parser nor PowerShell's string tokenizer (which treats Unicode smart
/// single quotes as delimiters too) ever parses the URL.
fn windows_start(url: &str) -> (String, Vec<String>) {
    use base64::Engine;
    let url_b64 = base64::engine::general_purpose::STANDARD.encode(url.as_bytes());
    let script = format!(
        "Start-Process -FilePath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{url_b64}')))"
    );
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    (
        "powershell.exe".to_string(),
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]
            .map(String::from)
            .to_vec(),
    )
}

fn run((program, args): (String, Vec<String>)) -> anyhow::Result<()> {
    let mut command = Command::new(&program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // A browser that was not running yet stays up after fob exits, and
    // Ctrl-C at a sign-in prompt must not reach it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }
    command
        .spawn()
        .with_context(|| format!("running {program}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn decoded_script(url: &str) -> String {
        let (program, args) = windows_start(url);
        assert_eq!(program, "powershell.exe");
        assert_eq!(
            args[..3],
            ["-NoProfile", "-NonInteractive", "-EncodedCommand"]
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&args[3])
            .unwrap();
        let utf16: Vec<u16> = bytes
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&utf16).unwrap()
    }

    fn decoded_url(url: &str) -> String {
        let script = decoded_script(url);
        let b64 = script
            .strip_prefix("Start-Process -FilePath ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('")
            .and_then(|s| s.strip_suffix("')))"))
            .unwrap_or_else(|| panic!("unexpected script: {script}"));
        assert!(
            b64.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
            "only base64 characters reach PowerShell's string literal: {b64}"
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn windows_start_passes_urls_without_powershell_quoting() {
        for url in [
            "https://github.com/settings/tokens/new?scopes=repo,read:org&description=omnifob",
            "https://example.com/?q=it's",
            // PowerShell treats Unicode smart single quotes as string delimiters too.
            "https://example.com/\u{2018}\u{2019}\u{201A}\u{201B};calc.exe",
        ] {
            assert_eq!(decoded_url(url), url);
        }
    }

    #[test]
    fn open_refuses_non_web_and_option_urls() {
        let config = Config::default();
        for bad in [
            "file:///etc/passwd",
            "ms-msdt:/id",
            "calc.exe",
            "--gpu-launcher=calc",
            "https://example.com/\ncalc",
        ] {
            assert!(open(&config, "none", bad).is_err(), "{bad:?}");
            assert!(open_default(bad).is_err(), "{bad:?}");
        }
    }
}
