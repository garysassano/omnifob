//! The system's default browser, so that AWS consoles of integrations that
//! name no browser are kept apart too.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Browser, BrowserType, Engine};
use crate::platform::command;

/// The Granted Containers add-on's id, as a Firefox profile records it in
/// `extensions.json`.
const GRANTED_CONTAINERS: &str = "{b5e0e8de-ebfe-4306-9528-bcc18241a490}";

/// Where the Granted Containers add-on is published.
const GRANTED_CONTAINERS_URL: &str = "https://addons.mozilla.org/firefox/addon/granted/";

/// How an AWS console opens when its integration names no browser.
#[derive(Debug, Clone)]
pub enum DefaultConsole {
    /// In the system's default browser, run by fob and kept apart from other
    /// profiles' consoles as that browser type does it.
    Apart(Browser),
    /// Through the system's opener, not kept apart from other consoles;
    /// `hint` says what would change that, when fob knows.
    Shared { hint: Option<String> },
}

/// How to open an AWS console when its integration names no browser: in
/// the default browser, kept apart, when fob recognises it and can keep its
/// consoles apart (a Firefox-based one only with the Granted Containers
/// add-on in its profile), and otherwise through the system's opener as
/// before. A `$BROWSER` naming a browser, which the opener honours, means
/// someone chose it on purpose, so it is left to the opener.
pub fn default_console() -> DefaultConsole {
    // Only Linux's xdg-open honours `$BROWSER`; macOS (`open`), Windows
    // (`ShellExecuteW`) and WSL (`powershell.exe`) ignore it, and editors like
    // VS Code Remote-WSL set `$BROWSER` in integrated terminals.
    if cfg!(target_os = "linux")
        && !crate::platform::is_wsl()
        && std::env::var("BROWSER").is_ok_and(|b| chooses_browser(&b))
    {
        return DefaultConsole::Shared { hint: None };
    }
    let Some(kind) = detect() else {
        tracing::debug!("default browser not recognised; consoles open through the opener");
        return DefaultConsole::Shared { hint: None };
    };
    tracing::debug!("default browser: {}", kind.name());
    console_for(kind, || has_granted_containers(kind))
}

/// The browser the system's opener shows a web page in, when fob can tell,
/// so that `fob login` and `fob console` can say where a page opened. On
/// Linux, a `$BROWSER` naming a browser decides instead of the desktop's
/// default. On WSL, `xdg-open` (1.2 and later), `wslview` and fob's own
/// PowerShell fallback all hand the page to Windows, unless a Linux desktop
/// runs (`$XDG_CURRENT_DESKTOP`), whose own default then applies.
pub fn default_browser() -> Option<BrowserType> {
    if crate::platform::is_wsl() {
        if std::env::var_os("XDG_CURRENT_DESKTOP").is_some_and(|d| !d.is_empty()) {
            return None;
        }
    } else if cfg!(target_os = "linux")
        && std::env::var("BROWSER").is_ok_and(|b| chooses_browser(&b))
    {
        return None;
    }
    detect()
}

/// Whether `$BROWSER` (a `:`-separated list of commands) chooses a browser,
/// rather than naming an opener that asks the system for its default, as
/// `BROWSER=xdg-open` or `wslview` does.
fn chooses_browser(value: &str) -> bool {
    const OPENERS: &[&str] = &[
        "xdg-open",
        "wslview",
        "sensible-browser",
        "x-www-browser",
        "www-browser",
        "gio",
        "open",
    ];
    value.split(':').any(|entry| {
        let program = entry.split_whitespace().next().unwrap_or_default();
        let name = program.rsplit('/').next().unwrap_or_default();
        !name.is_empty() && !OPENERS.contains(&name)
    })
}

/// [`default_console`] for a default browser of type `kind`; `add_on` says
/// whether a Firefox-based one has Granted Containers.
fn console_for(kind: BrowserType, add_on: impl FnOnce() -> bool) -> DefaultConsole {
    if kind.isolations().is_empty() {
        return DefaultConsole::Shared { hint: None };
    }
    if kind.engine() == Some(Engine::Gecko) && !add_on() {
        return DefaultConsole::Shared {
            hint: Some(format!(
                "{} opens the console in its regular tabs, where signing in as another AWS profile signs this one out; install the Granted Containers add-on ({GRANTED_CONTAINERS_URL}) to give each profile its own container",
                kind.name()
            )),
        };
    }
    DefaultConsole::Apart(Browser {
        kind,
        path: None,
        profile: None,
        command: Vec::new(),
        engine: None,
        isolate: None,
        containers: Vec::new(),
    })
}

/// The type of the system's default browser for `https` links, when fob
/// knows it. WSL asks Windows, whose browser is the desktop's and the one
/// fob finds first.
fn detect() -> Option<BrowserType> {
    if cfg!(target_os = "macos") {
        let home = std::env::home_dir()?;
        let plist = home.join(
            "Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist",
        );
        // `xml1` handles `<data>` and `<date>` entries that `plutil -convert json` rejects.
        let xml = output(command("plutil").args([
            "-convert".as_ref(),
            "xml1".as_ref(),
            "-o".as_ref(),
            "-".as_ref(),
            plist.as_os_str(),
        ]))?;
        from_bundle_id(&launch_services_handler(&xml)?)
    } else if cfg!(windows) {
        from_prog_id(&registry_prog_id(&output(&mut reg_query(command("reg")))?)?)
    } else if crate::platform::is_wsl() {
        if !crate::platform::wsl_interop() {
            return None;
        }
        let reg_exe = crate::platform::wsl_windows_program("reg.exe")?;
        let mut reg = command(reg_exe);
        // A Windows program warns about a Linux working directory.
        reg.current_dir(crate::platform::wsl_c_drive());
        from_prog_id(&registry_prog_id(&output(&mut reg_query(reg))?)?)
    } else {
        let id = output(command("xdg-settings").args(["get", "default-web-browser"]))?;
        from_desktop_id(&id)
    }
}

fn reg_query(mut reg: Command) -> Command {
    reg.args([
        "query",
        r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https",
        "/s",
    ]);
    reg
}

/// The standard output of `command`, when it ran and succeeded.
fn output(command: &mut Command) -> Option<String> {
    let stdout = crate::process::run(command, None, crate::process::Limits::PROBE)
        .ok()?
        .success()?;
    Some(String::from_utf8_lossy(&stdout).into_owned())
}

/// The `ProgId` of the `https` handler in `reg query ... /s` output:
/// `UserChoiceLatest`'s, which newer Windows 11 builds write, else
/// `UserChoice`'s.
fn registry_prog_id(output: &str) -> Option<String> {
    let mut key = "";
    let (mut latest, mut choice) = (None, None);
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("HKEY_") {
            key = line;
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some("ProgId"), Some("REG_SZ"), Some(value)) =
            (parts.next(), parts.next(), parts.next())
        {
            if key.contains(r"\UserChoiceLatest") {
                latest.get_or_insert_with(|| value.to_string());
            } else if key.ends_with(r"\UserChoice") {
                choice.get_or_insert_with(|| value.to_string());
            }
        }
    }
    latest.or(choice)
}

/// The browser a Windows `ProgId` belongs to, such as `ChromeHTML` or
/// `FirefoxURL-308046B0AF4A39CB` (Firefox adds its install's hash).
fn from_prog_id(id: &str) -> Option<BrowserType> {
    let name = id.split(['-', '.']).next()?.to_ascii_lowercase();
    Some(match name.as_str() {
        "chromehtml" => BrowserType::Chrome,
        "msedgehtm" => BrowserType::Edge,
        "bravehtml" => BrowserType::Brave,
        "vivaldihtm" => BrowserType::Vivaldi,
        "chromiumhtm" => BrowserType::Chromium,
        "thoriumhtm" => BrowserType::Thorium,
        "heliumhtm" => BrowserType::Helium,
        "firefoxurl" => BrowserType::Firefox,
        _ => return None,
    })
}

/// The browser an XDG desktop entry belongs to, as `xdg-settings get
/// default-web-browser` prints it: a distribution's, Flatpak's or Snap's.
fn from_desktop_id(id: &str) -> Option<BrowserType> {
    let id = id.trim();
    let id = id.strip_suffix(".desktop").unwrap_or(id);
    Some(match id.to_ascii_lowercase().as_str() {
        "google-chrome" | "com.google.chrome" => BrowserType::Chrome,
        "microsoft-edge" | "com.microsoft.edge" => BrowserType::Edge,
        "brave-browser" | "com.brave.browser" | "brave_brave" => BrowserType::Brave,
        "vivaldi-stable" | "com.vivaldi.vivaldi" => BrowserType::Vivaldi,
        "chromium" | "chromium-browser" | "org.chromium.chromium" | "chromium_chromium" => {
            BrowserType::Chromium
        }
        "thorium-browser" => BrowserType::Thorium,
        "helium" | "helium-browser" => BrowserType::Helium,
        "firefox" | "firefox-esr" | "org.mozilla.firefox" | "firefox_firefox" => {
            BrowserType::Firefox
        }
        "zen" | "zen-browser" | "app.zen_browser.zen" => BrowserType::Zen,
        "librewolf" | "io.gitlab.librewolf-community" => BrowserType::Librewolf,
        "waterfox" | "net.waterfox.waterfox" => BrowserType::Waterfox,
        "floorp" | "one.ablaze.floorp" => BrowserType::Floorp,
        _ => return None,
    })
}

/// The bundle id of the `https` handler (else the `http` one) in the
/// LaunchServices preferences XML plist (`plutil -convert xml1 -o -`).
/// macOS writes no entry while Safari is the default, so its absence means
/// Safari.
fn launch_services_handler(xml: &str) -> Option<String> {
    let (_, after_key) = xml.split_once("<key>LSHandlers</key>")?;
    let (_, after_array) = after_key.split_once("<array>")?;
    let (array, _) = after_array.split_once("</array>")?;
    let mut https = None;
    let mut http = None;
    let mut rest = array;
    while let Some((_, after_dict)) = rest.split_once("<dict>") {
        // Track nesting because handler dicts contain nested `<dict>` elements
        // such as `LSHandlerPreferredVersions`.
        let mut depth = 1usize;
        let mut cursor = after_dict;
        let mut end_offset = 0usize;
        while depth > 0 {
            let next_open = cursor.find("<dict>");
            let next_close = cursor.find("</dict>")?;
            if let Some(open) = next_open
                && open < next_close
            {
                depth += 1;
                let step = open + "<dict>".len();
                end_offset += step;
                cursor = &cursor[step..];
            } else {
                depth -= 1;
                if depth == 0 {
                    end_offset += next_close;
                } else {
                    let step = next_close + "</dict>".len();
                    end_offset += step;
                    cursor = &cursor[step..];
                }
            }
        }
        let dict = &after_dict[..end_offset];
        rest = &after_dict[end_offset + "</dict>".len()..];
        if let (Some(scheme), Some(role)) = (
            plist_string_value(dict, "LSHandlerURLScheme"),
            plist_string_value(dict, "LSHandlerRoleAll"),
        ) {
            if scheme == "https" && https.is_none() {
                https = Some(role);
            } else if scheme == "http" && http.is_none() {
                http = Some(role);
            }
        }
    }
    https.or(http)
}

/// Extracts `<string>VALUE</string>` immediately following `<key>NAME</key>`
/// at top level inside a plist `<dict>` body (ignoring nested `<dict>` keys).
fn plist_string_value(dict: &str, name: &str) -> Option<String> {
    let needle = format!("<key>{name}</key>");
    let mut depth = 0usize;
    let mut cursor = dict;
    while !cursor.is_empty() {
        let next_open = cursor.find("<dict>");
        let next_close = cursor.find("</dict>");
        let next_key = (depth == 0).then(|| cursor.find(&needle)).flatten();
        let earliest = [
            next_open.map(|i| (i, 0u8)),
            next_close.map(|i| (i, 1u8)),
            next_key.map(|i| (i, 2u8)),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(i, _)| *i)?;
        match earliest {
            (i, 0) => {
                depth += 1;
                cursor = &cursor[i + "<dict>".len()..];
            }
            (i, 1) => {
                depth = depth.saturating_sub(1);
                cursor = &cursor[i + "</dict>".len()..];
            }
            (i, _) => {
                let after = cursor[i + needle.len()..].trim_start();
                let value = after
                    .strip_prefix("<string>")?
                    .split_once("</string>")?
                    .0
                    .trim();
                return (!value.is_empty()).then(|| value.to_string());
            }
        }
    }
    None
}

/// The browser a macOS bundle id belongs to.
fn from_bundle_id(id: &str) -> Option<BrowserType> {
    Some(match id.to_ascii_lowercase().as_str() {
        "com.google.chrome" => BrowserType::Chrome,
        "com.microsoft.edgemac" => BrowserType::Edge,
        "com.brave.browser" => BrowserType::Brave,
        "com.vivaldi.vivaldi" => BrowserType::Vivaldi,
        "org.chromium.chromium" => BrowserType::Chromium,
        "org.chromium.thorium" => BrowserType::Thorium,
        "net.imput.helium" => BrowserType::Helium,
        "org.mozilla.firefox" | "org.mozilla.firefoxdeveloperedition" | "org.mozilla.nightly" => {
            BrowserType::Firefox
        }
        "app.zen-browser.zen" => BrowserType::Zen,
        "io.gitlab.librewolf-community" => BrowserType::Librewolf,
        "net.waterfox.waterfox" => BrowserType::Waterfox,
        "one.ablaze.floorp" => BrowserType::Floorp,
        _ => return None,
    })
}

/// Whether a profile of the Firefox-based browser `kind` that it starts by
/// default has the Granted Containers add-on, active. A profile folder fob
/// does not know counts as none, so the console opens as before.
fn has_granted_containers(kind: BrowserType) -> bool {
    // A profile outside the root is named by its absolute path, a Windows
    // one on WSL.
    let absolute = |path: &str| {
        if crate::platform::is_wsl() {
            super::wsl_linux_path(path)
        } else {
            Some(PathBuf::from(path))
        }
    };
    profile_roots(kind).iter().any(|root| {
        let Ok(ini) = std::fs::read_to_string(root.join("profiles.ini")) else {
            return false;
        };
        default_profiles(&ini, root, absolute)
            .iter()
            .any(|profile| {
                std::fs::read_to_string(profile.join("extensions.json"))
                    .is_ok_and(|json| add_on_active(&json))
            })
    })
}

/// The folders that hold the `profiles.ini` of the Firefox-based browser
/// `kind` on this system, its Flatpak and Snap ones included.
fn profile_roots(kind: BrowserType) -> Vec<PathBuf> {
    let windows = |relative: &str| {
        let app_data = if cfg!(windows) {
            std::env::var_os("APPDATA").map(PathBuf::from)
        } else {
            super::wsl_windows_folder("APPDATA")
        };
        app_data.map(|dir| relative.split('\\').fold(dir, |dir, part| dir.join(part)))
    };
    if cfg!(windows) || crate::platform::is_wsl() {
        return match kind {
            BrowserType::Firefox => windows(r"Mozilla\Firefox").into_iter().collect(),
            _ => Vec::new(),
        };
    }
    let Some(home) = std::env::home_dir() else {
        return Vec::new();
    };
    let relative: &[&str] = if cfg!(target_os = "macos") {
        match kind {
            BrowserType::Firefox => &["Library/Application Support/Firefox"],
            BrowserType::Zen => &["Library/Application Support/zen"],
            BrowserType::Librewolf => &["Library/Application Support/librewolf"],
            BrowserType::Waterfox => &["Library/Application Support/Waterfox"],
            BrowserType::Floorp => &["Library/Application Support/Floorp"],
            _ => &[],
        }
    } else {
        match kind {
            BrowserType::Firefox => &[
                ".mozilla/firefox",
                ".config/mozilla/firefox",
                "snap/firefox/common/.mozilla/firefox",
                ".var/app/org.mozilla.firefox/.mozilla/firefox",
                ".var/app/org.mozilla.firefox/config/mozilla/firefox",
            ],
            BrowserType::Zen => &[".zen", ".var/app/app.zen_browser.zen/.zen"],
            BrowserType::Librewolf => &[
                ".librewolf",
                ".var/app/io.gitlab.librewolf-community/.librewolf",
            ],
            BrowserType::Waterfox => &[".waterfox", ".var/app/net.waterfox.waterfox/.waterfox"],
            BrowserType::Floorp => &[".floorp", ".var/app/one.ablaze.floorp/.floorp"],
            _ => &[],
        }
    };
    relative.iter().map(|r| home.join(r)).collect()
}

/// The profile folders a `profiles.ini` in `root` says the browser starts
/// with: each install's `Default` (newer Firefox keeps one per install),
/// else the profile marked `Default=1`, else every profile. A profile's
/// `Path` is relative to `root` unless `IsRelative=0`, when `absolute`
/// turns it into a path fob can read; an install's `Default` repeats the
/// `Path` of the profile it names.
fn default_profiles(
    ini: &str,
    root: &Path,
    absolute: impl Fn(&str) -> Option<PathBuf>,
) -> Vec<PathBuf> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SectionKind {
        Install,
        Profile,
        Other,
    }
    struct Section {
        kind: SectionKind,
        path: Option<String>,
        relative: bool,
        default: bool,
    }
    let ini = ini.strip_prefix('\u{feff}').unwrap_or(ini);
    let mut sections: Vec<Section> = Vec::new();
    for line in ini.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let kind = if name.starts_with("Install") {
                SectionKind::Install
            } else if name.starts_with("Profile") {
                SectionKind::Profile
            } else {
                SectionKind::Other
            };
            sections.push(Section {
                kind,
                path: None,
                relative: true,
                default: false,
            });
            continue;
        }
        let (Some(section), Some((key, value))) = (sections.last_mut(), line.split_once('='))
        else {
            continue;
        };
        match (key.trim(), value.trim()) {
            ("Path", path) if section.kind == SectionKind::Profile => {
                section.path = Some(path.to_string())
            }
            ("Default", path) if section.kind == SectionKind::Install => {
                section.path = Some(path.to_string())
            }
            ("IsRelative", relative) => section.relative = relative != "0",
            ("Default", "1") if section.kind == SectionKind::Profile => section.default = true,
            _ => {}
        }
    }
    let resolve = |path: &str, relative: bool| {
        if relative {
            Some(
                path.split(['/', '\\'])
                    .fold(root.to_path_buf(), |dir, part| dir.join(part)),
            )
        } else {
            absolute(path)
        }
    };
    let profiles = sections
        .iter()
        .filter(|s| s.kind == SectionKind::Profile)
        .filter_map(|s| Some((s.path.as_deref()?, s.relative, s.default)));
    let declared_installs: Vec<&str> = sections
        .iter()
        .filter(|s| s.kind == SectionKind::Install)
        .filter_map(|s| s.path.as_deref())
        .collect();
    if !declared_installs.is_empty() {
        return declared_installs
            .into_iter()
            .filter_map(|path| {
                let relative = profiles
                    .clone()
                    .find(|(p, _, _)| *p == path)
                    .map_or_else(|| !looks_absolute(path), |(_, relative, _)| relative);
                resolve(path, relative)
            })
            .collect();
    }
    let declared_marked: Vec<(&str, bool)> = profiles
        .clone()
        .filter(|(_, _, default)| *default)
        .map(|(path, relative, _)| (path, relative))
        .collect();
    if !declared_marked.is_empty() {
        return declared_marked
            .into_iter()
            .filter_map(|(path, relative)| resolve(path, relative))
            .collect();
    }
    profiles
        .filter_map(|(path, relative, _)| resolve(path, relative))
        .collect()
}

/// Whether a path in `profiles.ini` is absolute: `/...`, `\\...` or a
/// Windows drive's `C:\...`.
fn looks_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(['/', '\\'])
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Whether a profile's `extensions.json` lists Granted Containers as active.
fn add_on_active(json: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
        return false;
    };
    value
        .get("addons")
        .and_then(|a| a.as_array())
        .is_some_and(|addons| {
            addons.iter().any(|a| {
                a.get("id").and_then(|id| id.as_str()) == Some(GRANTED_CONTAINERS)
                    && a.get("active").and_then(|x| x.as_bool()) == Some(true)
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Isolation;

    #[test]
    fn browser_variable_chooses_only_when_it_names_a_browser() {
        for value in [
            "xdg-open",
            "/usr/bin/wslview",
            "sensible-browser:x-www-browser",
            "",
            "gio open",
        ] {
            assert!(!chooses_browser(value), "{value}");
        }
        for value in [
            "firefox",
            "true",
            "xdg-open:/opt/chrome/chrome",
            "chromium %s",
        ] {
            assert!(chooses_browser(value), "{value}");
        }
    }

    #[test]
    fn windows_names_the_https_handler_by_prog_id() {
        let output = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice\r\n    ProgId    REG_SZ    FirefoxURL-308046B0AF4A39CB\r\n    Hash    REG_SZ    abc=\r\n";
        let id = registry_prog_id(output).unwrap();
        assert_eq!(id, "FirefoxURL-308046B0AF4A39CB");
        assert_eq!(from_prog_id(&id), Some(BrowserType::Firefox));

        let newer = "HKEY_CURRENT_USER\\...\\https\\UserChoice\n    ProgId    REG_SZ    MSEdgeHTM\nHKEY_CURRENT_USER\\...\\https\\UserChoiceLatest\nHKEY_CURRENT_USER\\...\\https\\UserChoiceLatest\\ProgId\n    ProgId    REG_SZ    ChromeHTML\n";
        assert_eq!(registry_prog_id(newer).as_deref(), Some("ChromeHTML"));
        assert_eq!(registry_prog_id("HKEY_CURRENT_USER\\x\\https\n"), None);

        for (id, kind) in [
            ("ChromeHTML", BrowserType::Chrome),
            ("MSEdgeHTM", BrowserType::Edge),
            ("BraveHTML", BrowserType::Brave),
            ("VivaldiHTM.ABC123", BrowserType::Vivaldi),
            ("ChromiumHTM.XYZ", BrowserType::Chromium),
        ] {
            assert_eq!(from_prog_id(id), Some(kind), "{id}");
        }
        // Not prefixes or substrings: a lookalike stays unrecognised.
        for id in [
            "ChromeHTMLX",
            "IE.HTTPS",
            "AppXq0fevzme2pys62n3e0fbqa7peapykr8v",
            "",
        ] {
            assert_eq!(from_prog_id(id), None, "{id}");
        }
    }

    #[test]
    fn linux_names_the_default_by_desktop_entry() {
        for (id, kind) in [
            ("firefox.desktop\n", BrowserType::Firefox),
            ("org.mozilla.firefox.desktop", BrowserType::Firefox),
            ("firefox_firefox.desktop", BrowserType::Firefox),
            ("google-chrome.desktop", BrowserType::Chrome),
            ("com.google.Chrome.desktop", BrowserType::Chrome),
            ("chromium-browser.desktop", BrowserType::Chromium),
            ("app.zen_browser.zen.desktop", BrowserType::Zen),
        ] {
            assert_eq!(from_desktop_id(id), Some(kind), "{id}");
        }
        for id in ["", "\n", "org.gnome.Epiphany.desktop", "knowledge.desktop"] {
            assert_eq!(from_desktop_id(id), None, "{id}");
        }
    }

    #[test]
    fn macos_names_the_default_by_bundle_id() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>LSHandlers</key>
  <array>
    <dict>
      <key>LSHandlerContentType</key><string>public.html</string>
      <key>LSHandlerRoleAll</key><string>com.apple.safari</string>
      <key>LSHandlerData</key><data>AAAA</data>
      <key>LSHandlerDate</key><date>2026-01-01T00:00:00Z</date>
    </dict>
    <dict>
      <key>LSHandlerURLScheme</key><string>http</string>
      <key>LSHandlerRoleAll</key><string>com.google.chrome</string>
    </dict>
    <dict>
      <key>LSHandlerURLScheme</key><string>https</string>
      <key>LSHandlerPreferredVersions</key>
      <dict><key>LSHandlerRoleAll</key><string>-</string></dict>
      <key>LSHandlerRoleAll</key><string>org.mozilla.firefox</string>
    </dict>
  </array>
</dict></plist>"#;
        let id = launch_services_handler(xml).unwrap();
        assert_eq!(from_bundle_id(&id), Some(BrowserType::Firefox));
        let http_only = r#"<plist><dict><key>LSHandlers</key><array><dict><key>LSHandlerURLScheme</key><string>http</string><key>LSHandlerRoleAll</key><string>com.google.Chrome</string></dict></array></dict></plist>"#;
        assert_eq!(
            launch_services_handler(http_only).and_then(|id| from_bundle_id(&id)),
            Some(BrowserType::Chrome)
        );
        // No entry while Safari is the default.
        assert_eq!(
            launch_services_handler(
                "<plist><dict><key>LSHandlers</key><array></array></dict></plist>"
            ),
            None
        );
        assert_eq!(from_bundle_id("com.apple.safari"), None);
    }

    #[test]
    fn firefox_profiles_started_by_default_are_the_ones_checked() {
        let root = Path::new("/r");
        let ini = "[Install308046B0AF4A39CB]\nDefault=Profiles/b.default-release\nLocked=1\n\n[Profile1]\nName=default\nIsRelative=1\nPath=Profiles/a.default\nDefault=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/b.default-release\n";
        let absolute = |path: &str| Some(PathBuf::from(path));
        assert_eq!(
            default_profiles(ini, root, absolute),
            [root.join("Profiles").join("b.default-release")]
        );
        let marked = "[Profile0]\nPath=x\n[Profile1]\nPath=/abs/y\nIsRelative=0\nDefault=1\n";
        assert_eq!(
            default_profiles(marked, root, absolute),
            [PathBuf::from("/abs/y")]
        );
        let none_marked = "[General]\nVersion=2\n[Profile0]\nPath=x\n[Profile1]\nPath=y\n";
        assert_eq!(
            default_profiles(none_marked, root, absolute),
            [root.join("x"), root.join("y")]
        );
        assert!(default_profiles("", root, absolute).is_empty());

        // An install's default outside the root keeps its absolute path,
        // converted as `absolute` says (a Windows path on WSL).
        let elsewhere = r"[InstallABC]
Default=D:\Firefox\work
[Profile0]
Name=work
IsRelative=0
Path=D:\Firefox\work
";
        let wsl =
            |path: &str| (path == r"D:\Firefox\work").then(|| PathBuf::from("/mnt/d/Firefox/work"));
        assert_eq!(
            default_profiles(elsewhere, root, wsl),
            [PathBuf::from("/mnt/d/Firefox/work")]
        );
        let unlisted = "[InstallABC]\nDefault=/home/me/ff\n";
        assert_eq!(
            default_profiles(unlisted, root, absolute),
            [PathBuf::from("/home/me/ff")]
        );
        // A path that cannot be converted is skipped, not read as relative,
        // and does not fall through to another profile in profiles.ini.
        let elsewhere_with_other = format!(
            "{elsewhere}[Profile1]\nName=other\nIsRelative=1\nPath=Profiles/other\nDefault=1\n"
        );
        assert!(default_profiles(&elsewhere_with_other, root, |_| None).is_empty());

        // UTF-8 BOM on the first section header and non-Profile sections are handled.
        let bom = "\u{feff}[InstallABC]\nDefault=Profiles/a\n[BackgroundTasksProfiles]\nPath=Profiles/bg\n[Profile0]\nIsRelative=1\nPath=Profiles/a\n";
        assert_eq!(
            default_profiles(bom, root, absolute),
            [root.join("Profiles").join("a")]
        );
    }

    #[test]
    fn granted_containers_counts_only_when_active() {
        let addon = |active: bool| {
            format!(
                r#"{{"schemaVersion":36,"addons":[{{"id":"uBlock0@raymondhill.net","active":true}},{{"id":"{GRANTED_CONTAINERS}","active":{active}}}]}}"#
            )
        };
        assert!(add_on_active(&addon(true)));
        assert!(!add_on_active(&addon(false)));
        assert!(!add_on_active(r#"{"addons":[]}"#));
        assert!(!add_on_active("not json"));
    }

    #[test]
    fn the_default_browser_keeps_consoles_apart_where_it_can() {
        let DefaultConsole::Apart(chrome) = console_for(BrowserType::Chrome, || unreachable!())
        else {
            panic!("Chrome keeps consoles apart in profiles");
        };
        assert_eq!(chrome.isolation(), Isolation::Profile);

        let DefaultConsole::Apart(firefox) = console_for(BrowserType::Firefox, || true) else {
            panic!("Firefox with the add-on keeps consoles apart in containers");
        };
        assert_eq!(firefox.isolation(), Isolation::Container);

        let DefaultConsole::Shared { hint: Some(hint) } =
            console_for(BrowserType::Firefox, || false)
        else {
            panic!("Firefox without the add-on opens as before, with a hint");
        };
        assert!(hint.contains("Granted Containers"), "{hint}");
        assert!(hint.contains(GRANTED_CONTAINERS_URL), "{hint}");

        assert!(matches!(
            console_for(BrowserType::Safari, || unreachable!()),
            DefaultConsole::Shared { hint: None }
        ));
    }
}
