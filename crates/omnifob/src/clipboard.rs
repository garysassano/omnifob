//! Reading the system clipboard through the platform's own tools, so a token
//! copied in the browser reaches omnifob without being pasted on screen, and
//! writing to it, over SSH through the local terminal.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, bail};
use omnifob_core::process::{self, Limits};

/// Commands that print the clipboard, in order of preference for this
/// platform.
fn readers() -> Vec<(&'static str, OsString, Vec<&'static str>)> {
    // Windows PowerShell writes to a pipe in the console's code page unless
    // told otherwise, which mangles anything outside ASCII.
    let ps_args = vec![
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Clipboard",
    ];
    if cfg!(target_os = "macos") {
        vec![("pbpaste", OsString::from("pbpaste"), vec![])]
    } else if cfg!(windows) {
        vec![("powershell.exe", OsString::from("powershell.exe"), ps_args)]
    } else {
        let mut readers = Vec::new();
        let wsl_ps_fallback = if omnifob_core::platform::is_wsl() {
            if let Some(on_path) = omnifob_core::platform::find_on_path("powershell.exe") {
                readers.push(("powershell.exe", OsString::from(on_path), ps_args.clone()));
                None
            } else {
                omnifob_core::platform::wsl_windows_program("powershell.exe")
            }
        } else {
            None
        };
        readers.push(("wl-paste", OsString::from("wl-paste"), vec!["--no-newline"]));
        readers.push((
            "xclip",
            OsString::from("xclip"),
            vec!["-selection", "clipboard", "-o"],
        ));
        readers.push((
            "xsel",
            OsString::from("xsel"),
            vec!["--clipboard", "--output"],
        ));
        if let Some(fallback) = wsl_ps_fallback {
            readers.push(("powershell.exe", OsString::from(fallback), ps_args));
        }
        readers
    }
}

/// How long a clipboard tool may take. `powershell.exe` through WSL interop
/// takes a few seconds to start cold.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The most text read from the clipboard: far more than any token or secret.
const MAX_TEXT: usize = 1 << 20;

/// Returns the clipboard's text, trimmed.
pub fn read() -> anyhow::Result<String> {
    let limits = Limits {
        timeout: TIMEOUT,
        max_output: MAX_TEXT,
    };
    let mut tried = Vec::new();
    for (label, program, args) in readers() {
        let stdout = match process::run(Command::new(program).args(&args), None, limits) {
            Ok(done) if done.status.success() => done.stdout,
            Err(process::Error::TooMuchOutput(_)) => {
                bail!("the clipboard holds more than 1 MiB; copy only the token or secret")
            }
            _ => {
                tried.push(label);
                continue;
            }
        };
        let text = String::from_utf8(stdout).context("the clipboard does not hold text")?;
        return Ok(text.trim().to_string());
    }
    bail!("could not read the clipboard (tried {})", tried.join(", "))
}

/// Commands that set the clipboard from their stdin, in order of preference
/// for this platform.
fn writers() -> Vec<(&'static str, OsString, Vec<&'static str>)> {
    if cfg!(target_os = "macos") {
        vec![("pbcopy", OsString::from("pbcopy"), vec![])]
    } else if cfg!(windows) {
        vec![("clip.exe", OsString::from("clip.exe"), vec![])]
    } else {
        let mut writers = Vec::new();
        let wsl_clip_fallback = if omnifob_core::platform::is_wsl() {
            if let Some(on_path) = omnifob_core::platform::find_on_path("clip.exe") {
                writers.push(("clip.exe", OsString::from(on_path), vec![]));
                None
            } else {
                omnifob_core::platform::wsl_windows_program("clip.exe")
            }
        } else {
            None
        };
        writers.push(("wl-copy", OsString::from("wl-copy"), vec![]));
        writers.push((
            "xclip",
            OsString::from("xclip"),
            vec!["-selection", "clipboard"],
        ));
        writers.push((
            "xsel",
            OsString::from("xsel"),
            vec!["--clipboard", "--input"],
        ));
        if let Some(fallback) = wsl_clip_fallback {
            writers.push(("clip.exe", OsString::from(fallback), vec![]));
        }
        writers
    }
}

/// Whether this runs over SSH, where the clipboard that matters is the
/// local terminal's, not this machine's.
pub fn over_ssh() -> bool {
    ["SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()))
}

/// Puts `text` on the clipboard; returns where it went, for a message. Over
/// SSH it asks the local terminal to set its clipboard (OSC 52, as tmux,
/// Neovim and aws-sso-cli do); otherwise it runs the platform's tool.
pub fn write(text: &str) -> anyhow::Result<&'static str> {
    if over_ssh() {
        let mut terminal = std::io::stderr();
        if !terminal.is_terminal() {
            bail!("no terminal to copy through over SSH; use --print");
        }
        let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let multiplexer = if set("TMUX") {
            Some(Multiplexer::Tmux)
        } else if set("STY") {
            Some(Multiplexer::Screen)
        } else {
            None
        };
        terminal.write_all(osc52(text, multiplexer).as_bytes())?;
        terminal.flush()?;
        return Ok("to your terminal's clipboard (OSC 52)");
    }
    let mut tried = Vec::new();
    for (label, program, args) in writers() {
        // A tool that exits without reading (no display for it) fails the
        // write, and the next one is tried; each is reaped either way.
        let status = process::run_quietly(
            Command::new(program).args(&args),
            Some(text.as_bytes()),
            TIMEOUT,
        );
        if status.is_ok_and(|s| s.success()) {
            return Ok("to the clipboard");
        }
        tried.push(label);
    }
    bail!(
        "could not write to the clipboard (tried {}); use --print",
        tried.join(", ")
    )
}

/// The OSC 52 sequence that sets the terminal's clipboard to `text`, wrapped
/// for tmux to pass on when `tmux` is set.
/// A terminal multiplexer that passes OSC 52 on only inside its own
/// escape (DCS passthrough).
#[derive(Clone, Copy)]
enum Multiplexer {
    Tmux,
    Screen,
}

fn osc52(text: &str, multiplexer: Option<Multiplexer>) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(text);
    let sequence = format!("\x1b]52;c;{encoded}\x07");
    match multiplexer {
        Some(Multiplexer::Tmux) => {
            format!("\x1bPtmux;{}\x1b\\", sequence.replace('\x1b', "\x1b\x1b"))
        }
        // screen passes a DCS string on as it is.
        Some(Multiplexer::Screen) => format!("\x1bP{sequence}\x1b\\"),
        None => sequence,
    }
}

/// Reads a token from the clipboard, refusing anything that does not look
/// like one, such as a URL or a sentence copied earlier.
pub fn read_token() -> anyhow::Result<String> {
    let text = read()?;
    if text.is_empty() {
        bail!("the clipboard is empty; copy the token first");
    }
    if text.len() < 20 || text.chars().any(|c| c.is_whitespace() || c == '/') {
        bail!("the clipboard does not look like a token; copy the token first");
    }
    Ok(text)
}

/// Reads a stored token integration's secret from the clipboard. Secrets
/// take many shapes (base64 with `/`, short API keys), so only what is
/// clearly not one is refused: nothing, text with whitespace, or a URL.
pub fn read_secret() -> anyhow::Result<String> {
    check_secret(read()?)
}

fn check_secret(text: String) -> anyhow::Result<String> {
    if text.is_empty() {
        bail!("the clipboard is empty; copy the secret first");
    }
    let lower = text.to_ascii_lowercase();
    if text.chars().any(char::is_whitespace)
        || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
        bail!("the clipboard does not look like a secret; copy the secret first");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc52_carries_the_text_in_base64() {
        assert_eq!(osc52("hi", None), "\x1b]52;c;aGk=\x07");
        assert_eq!(
            osc52("hi", Some(Multiplexer::Tmux)),
            "\x1bPtmux;\x1b\x1b]52;c;aGk=\x07\x1b\\"
        );
        assert_eq!(
            osc52("hi", Some(Multiplexer::Screen)),
            "\x1bP\x1b]52;c;aGk=\x07\x1b\\"
        );
    }

    #[test]
    fn secrets_may_have_any_shape_but_a_url_or_a_sentence() {
        for ok in ["abc", "a/b+c==", "ukc_0123/xyz"] {
            assert_eq!(check_secret(ok.into()).unwrap(), ok);
        }
        for bad in ["", "two words", "https://example.com/token", "HTTP://x"] {
            assert!(check_secret(bad.into()).is_err(), "{bad}");
        }
    }
}
