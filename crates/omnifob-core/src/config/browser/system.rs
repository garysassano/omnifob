//! The system's default browser, so that AWS consoles of integrations that
//! name no browser are kept apart too.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{Browser, BrowserType, Engine};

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
    if std::env::var("BROWSER").is_ok_and(|b| chooses_browser(&b)) {
        return DefaultConsole::Shared { hint: None };
    }
    let Some(kind) = detect() else {
        tracing::debug!("default browser not recognised; consoles open through the opener");
        return DefaultConsole::Shared { hint: None };
    };
    tracing::debug!("default browser: {}", kind.name());
    console_for(kind, || has_granted_containers(kind))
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
        let json = output(Command::new("plutil").args([
            "-convert".as_ref(),
            "json".as_ref(),
            "-o".as_ref(),
            "-".as_ref(),
            plist.as_os_str(),
        ]))?;
        from_bundle_id(&launch_services_handler(&json)?)
    } else if cfg!(windows) {
        from_prog_id(&registry_prog_id(&output(&mut reg_query(Command::new(
            "reg",
        )))?)?)
    } else if crate::platform::is_wsl() {
        if !crate::platform::wsl_interop() {
            return None;
        }
        let mut reg = Command::new("reg.exe");
        // A Windows program warns about a Linux working directory.
        reg.current_dir(super::wsl_c_drive());
        from_prog_id(&registry_prog_id(&output(&mut reg_query(reg))?)?)
    } else {
        let id = output(Command::new("xdg-settings").args(["get", "default-web-browser"]))?;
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
    let out = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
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
/// LaunchServices preferences, converted to JSON. macOS writes no entry
/// while Safari is the default, so its absence means Safari.
fn launch_services_handler(json: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let handlers = value.get("LSHandlers")?.as_array()?;
    let handler = |scheme: &str| {
        handlers.iter().find_map(|h| {
            (h.get("LSHandlerURLScheme")?.as_str()? == scheme)
                .then(|| h.get("LSHandlerRoleAll")?.as_str().map(str::to_string))
                .flatten()
        })
    };
    handler("https").or_else(|| handler("http"))
}

/// The browser a macOS bundle id belongs to.
fn from_bundle_id(id: &str) -> Option<BrowserType> {
    Some(match id.to_ascii_lowercase().as_str() {
        "com.google.chrome" => BrowserType::Chrome,
        "com.microsoft.edgemac" => BrowserType::Edge,
        "com.brave.browser" => BrowserType::Brave,
        "com.vivaldi.vivaldi" => BrowserType::Vivaldi,
        "org.chromium.chromium" => BrowserType::Chromium,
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
    struct Section {
        install: bool,
        path: Option<String>,
        relative: bool,
        default: bool,
    }
    let mut sections: Vec<Section> = Vec::new();
    for line in ini.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push(Section {
                install: name.starts_with("Install"),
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
            ("Path", path) if !section.install => section.path = Some(path.to_string()),
            ("Default", path) if section.install => section.path = Some(path.to_string()),
            ("IsRelative", relative) => section.relative = relative != "0",
            ("Default", "1") => section.default = true,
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
        .filter(|s| !s.install)
        .filter_map(|s| Some((s.path.as_deref()?, s.relative, s.default)));
    let installs: Vec<PathBuf> = sections
        .iter()
        .filter(|s| s.install)
        .filter_map(|s| {
            let path = s.path.as_deref()?;
            let relative = profiles
                .clone()
                .find(|(p, _, _)| *p == path)
                .map_or_else(|| !looks_absolute(path), |(_, relative, _)| relative);
            resolve(path, relative)
        })
        .collect();
    if !installs.is_empty() {
        return installs;
    }
    let marked: Vec<PathBuf> = profiles
        .clone()
        .filter(|(_, _, default)| *default)
        .filter_map(|(path, relative, _)| resolve(path, relative))
        .collect();
    if !marked.is_empty() {
        return marked;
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
        let json = r#"{"LSHandlers":[
            {"LSHandlerContentType":"public.html","LSHandlerRoleAll":"com.apple.safari"},
            {"LSHandlerURLScheme":"http","LSHandlerRoleAll":"com.google.chrome"},
            {"LSHandlerURLScheme":"https","LSHandlerRoleAll":"org.mozilla.firefox","LSHandlerPreferredVersions":{"LSHandlerRoleAll":"-"}}
        ]}"#;
        let id = launch_services_handler(json).unwrap();
        assert_eq!(from_bundle_id(&id), Some(BrowserType::Firefox));
        let http_only = r#"{"LSHandlers":[{"LSHandlerURLScheme":"http","LSHandlerRoleAll":"com.google.Chrome"}]}"#;
        assert_eq!(
            launch_services_handler(http_only).and_then(|id| from_bundle_id(&id)),
            Some(BrowserType::Chrome)
        );
        // No entry while Safari is the default.
        assert_eq!(launch_services_handler(r#"{"LSHandlers":[]}"#), None);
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
        // A path that cannot be converted is skipped, not read as relative.
        assert!(default_profiles(elsewhere, root, |_| None).is_empty());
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
