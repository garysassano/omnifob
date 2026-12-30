//! Opening sign-in and console URLs in the browser an integration names.

use std::process::{Command, Stdio};

use anyhow::Context;
use omnifob_core::config::{
    Browser, BrowserType, DefaultConsole, check_web_url, default_browser, default_console,
};
use omnifob_core::{Config, Profile};

/// Which browser a sign-in page will open in, before opening it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// Key in `[browsers]`, or `None` for the system's default browser.
    pub(crate) key: Option<String>,
    /// Human-readable description, e.g. `Firefox (browser 'work')`,
    /// `Firefox` or `Google Chrome (default browser)`.
    pub(crate) label: String,
    /// `true` when the target names a `[browsers]` entry rather than the
    /// system's default browser. Clicking a terminal OSC 8 link would open the
    /// system default instead, so the UI avoids wrapping the action banner in
    /// OSC 8 when this is `true`.
    pub(crate) custom: bool,
}

fn target_for_browser(key: &str, browser: &Browser) -> Target {
    Target {
        key: Some(key.to_string()),
        label: entry_name(key, browser),
        custom: true,
    }
}

fn default_target(default: Option<BrowserType>) -> Target {
    Target {
        key: None,
        label: default.map_or_else(|| "your browser".to_string(), default_name),
        custom: false,
    }
}

/// Every browser target the user can pick from on the sign-in screen: the
/// integration's own target first, followed by every other `[browsers]` entry,
/// then the system default (if not already first). An entry that opens
/// sign-ins where the system default does is not listed next to it.
pub(crate) fn targets(config: &Config, name: &str) -> Vec<Target> {
    targets_with(config, name, default_browser())
}

/// [`targets`], with `default` as the system's default browser.
fn targets_with(config: &Config, name: &str, default: Option<BrowserType>) -> Vec<Target> {
    // Without a path or profile, an entry opens its browser as the system does.
    let is_default = |browser: &Browser| {
        default == Some(browser.kind) && browser.path.is_none() && browser.profile.is_none()
    };
    let own = configured_browser(config, name).ok().flatten();
    let mut list = vec![match own {
        Some((key, browser)) => target_for_browser(key, browser),
        None => default_target(default),
    }];
    list.extend(
        config
            .browsers
            .iter()
            .filter(|(key, browser)| {
                own.is_none_or(|(own, _)| own != key.as_str()) && !is_default(browser)
            })
            .map(|(key, browser)| target_for_browser(key, browser)),
    );
    if own.is_some_and(|(_, browser)| !is_default(browser)) {
        list.push(default_target(default));
    }
    list
}

/// Opens `url` in an explicit [`Target`] chosen by the user on the sign-in
/// screen (either a named `[browsers]` entry or the system's default browser).
pub(crate) fn open_target(
    config: &Config,
    target: &Target,
    url: &str,
) -> anyhow::Result<Option<String>> {
    check_web_url(url)?;
    if let Some(key) = &target.key
        && let Some(browser) = config.browsers.get(key)
    {
        run(browser.command_for(url)?)?;
        return Ok(Some(configured(key, browser)));
    }
    open_default(url)?;
    Ok(default_browser().map(default))
}

/// Opens `url` in the browser that integration `name` names in `[browsers]`,
/// or in the system's default browser. Returns where it opened, for the
/// line that says so (see [`configured`] and [`default`]), or `None` when
/// fob cannot tell which browser the system's opener picked.
pub(crate) fn open(config: &Config, name: &str, url: &str) -> anyhow::Result<Option<String>> {
    check_web_url(url)?;
    match configured_browser(config, name)? {
        Some((key, browser)) => {
            run(browser.command_for(url)?)?;
            Ok(Some(configured(key, browser)))
        }
        None => {
            open_default(url)?;
            Ok(default_browser().map(default))
        }
    }
}

/// Opens `url`, the console of `profile`, in its integration's browser,
/// isolated from other profiles' consoles as that browser's `isolate` says,
/// or in the system's default browser, isolated where fob can. Returns
/// where it opened, as [`open`] does.
pub(crate) fn open_console(
    config: &Config,
    profile: &Profile,
    url: &str,
) -> anyhow::Result<Option<String>> {
    check_web_url(url)?;
    if !omnifob_core::providers::console_signs_in(config, profile) {
        return open(config, &profile.integration, url);
    }
    match configured_browser(config, &profile.integration)? {
        Some((key, browser)) => {
            run(browser.console_command_for(url, profile)?)?;
            Ok(Some(configured(key, browser)))
        }
        None => open_default_console(profile, url),
    }
}

/// The browser integration `name` names, with its key in `[browsers]`.
fn configured_browser<'a>(
    config: &'a Config,
    name: &str,
) -> anyhow::Result<Option<(&'a str, &'a Browser)>> {
    let Some(browser) = config.browser_for(name)? else {
        return Ok(None);
    };
    let key = config.integration(name)?.browser().unwrap_or_default();
    Ok(Some((key, browser)))
}

/// What to call browser `key` from `[browsers]`: "Google Chrome (browser
/// 'work')", "Google Chrome" when its key only repeats its type (`chrome`),
/// or "browser 'work'" for a `command` one.
fn entry_name(key: &str, browser: &Browser) -> String {
    match browser.kind {
        BrowserType::Command => format!("browser '{key}'"),
        kind if BrowserType::known(key) == Some(kind) => kind.name().to_string(),
        kind => format!("{} (browser '{key}')", kind.name()),
    }
}

/// What to call the system's default browser: "Firefox (default browser)".
fn default_name(kind: BrowserType) -> String {
    format!("{} (default browser)", kind.name())
}

/// Where a page opened in browser `key` from `[browsers]`: "in Google Chrome
/// (browser 'work')", or "with browser 'work'" for a `command` one.
fn configured(key: &str, browser: &Browser) -> String {
    let preposition = match browser.kind {
        BrowserType::Command => "with",
        _ => "in",
    };
    format!("{preposition} {}", entry_name(key, browser))
}

/// Where a page opened in the system's default browser: "in Firefox (default
/// browser)".
fn default(kind: BrowserType) -> String {
    format!("in {}", default_name(kind))
}

/// Opens an AWS console in the system's default browser, kept apart from
/// other profiles' consoles when fob recognises the browser and can, and
/// through the opener otherwise, with a hint when one would help. Returns
/// where it opened, as [`open`] does.
fn open_default_console(profile: &Profile, url: &str) -> anyhow::Result<Option<String>> {
    match default_console() {
        DefaultConsole::Apart(browser) => match browser.console_command_for(url, profile) {
            Ok(command) => {
                run(command)?;
                return Ok(Some(default(browser.kind)));
            }
            Err(e) => tracing::debug!("{e:#}; opening the console through the opener"),
        },
        DefaultConsole::Shared { hint: Some(hint) } => eprintln!("fob: {hint}"),
        DefaultConsole::Shared { hint: None } => {}
    }
    open_default(url)?;
    Ok(default_browser().map(default))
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
    let program = omnifob_core::platform::wsl_windows_program("powershell.exe")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "powershell.exe".to_string());
    (
        program,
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
        assert_eq!(
            std::path::Path::new(&program)
                .file_name()
                .and_then(|n| n.to_str()),
            Some("powershell.exe")
        );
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
    fn says_which_browser_a_page_opened_in() {
        let browser = |kind: &str| -> Browser {
            serde_json::from_value(serde_json::json!({ "type": kind })).unwrap()
        };
        assert_eq!(
            configured("work", &browser("chrome")),
            "in Google Chrome (browser 'work')"
        );
        assert_eq!(configured("chrome", &browser("chrome")), "in Google Chrome");
        assert_eq!(
            configured("chrome", &browser("firefox")),
            "in Firefox (browser 'chrome')"
        );
        assert_eq!(
            configured("flatpak", &browser("command")),
            "with browser 'flatpak'"
        );
        assert_eq!(
            default(BrowserType::Firefox),
            "in Firefox (default browser)"
        );
    }

    #[test]
    fn targets_puts_integration_browser_first_then_others_and_default() {
        let config = Config::parse(
            r#"
[browsers.work]
type = "firefox"

[browsers.personal]
type = "chrome"

[integrations.acme]
type = "github"
username = "octocat"
browser = "work"

[integrations.plain]
type = "github"
username = "octocat"
"#,
        )
        .unwrap();

        let acme = targets_with(&config, "acme", None);
        assert_eq!(acme.len(), 3);
        assert_eq!(acme[0].key.as_deref(), Some("work"));
        assert!(acme[0].custom);
        assert_eq!(acme[1].key.as_deref(), Some("personal"));
        assert!(acme[1].custom);
        assert_eq!(acme[2].key, None);
        assert!(!acme[2].custom);

        let plain = targets_with(&config, "plain", None);
        assert_eq!(plain.len(), 3);
        assert_eq!(plain[0].key, None);
        assert!(!plain[0].custom);
        assert_eq!(plain[1].key.as_deref(), Some("personal"));
        assert_eq!(plain[2].key.as_deref(), Some("work"));
    }

    #[test]
    fn targets_list_the_default_browser_once() {
        let config = Config::parse(
            r#"
[browsers.work]
type = "firefox"
profile = "work"

[integrations.fox]
type = "github"
username = "octocat"
browser = "firefox"

[integrations.chrome]
type = "github"
username = "octocat"
browser = "chrome"

[integrations.plain]
type = "github"
username = "octocat"
"#,
        )
        .unwrap();
        let labels = |name: &str, default| -> Vec<String> {
            targets_with(&config, name, default)
                .into_iter()
                .map(|target| target.label)
                .collect()
        };

        // A Firefox profile of its own is another place, so it stays.
        let firefox = Some(BrowserType::Firefox);
        assert_eq!(
            labels("fox", firefox),
            ["Firefox", "Google Chrome", "Firefox (browser 'work')"]
        );
        assert_eq!(
            labels("chrome", firefox),
            [
                "Google Chrome",
                "Firefox (browser 'work')",
                "Firefox (default browser)"
            ]
        );
        assert_eq!(
            labels("plain", firefox),
            [
                "Firefox (default browser)",
                "Google Chrome",
                "Firefox (browser 'work')"
            ]
        );
        // With an unknown default, nothing is known to repeat it.
        assert_eq!(
            labels("fox", None),
            [
                "Firefox",
                "Google Chrome",
                "Firefox (browser 'work')",
                "your browser"
            ]
        );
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
