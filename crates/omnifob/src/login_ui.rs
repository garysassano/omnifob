//! Terminal layout and interactive controls for `fob login`.
//!
//! At an interactive human terminal, sign-ins render a clean layout inspired by
//! modern CLIs: a compact header, the full URL, a horizontal-ruled action
//! banner, prominent device codes, and single-key shortcuts while waiting
//! (`Enter`/`o` to open in the integration's configured browser, `u`/`c` to
//! copy URL/code, `d` to switch to cross-device sign-in, `Ctrl+C`/`Esc`/`q` to
//! cancel).
//!
//! When running under a coding agent, in a script/pipe, or with `NO_COLOR`,
//! output stays plain text with no ANSI escapes, OSC 8 hyperlinks, or raw-mode
//! prompts.

use std::future::Future;
use std::io::{IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::bail;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use omnifob_core::Config;
use tokio::sync::oneshot;

use crate::{agent, browser, clipboard, interactive, logging};

/// Header style for interactive sign-in screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginStyle {
    /// Small gradient half-block key-fob mark + title line.
    Pixel,
    /// Single crisp header line (`◆ fob · Sign in to ...`).
    Compact,
    /// No header — go straight to the prompt.
    Minimal,
}

impl LoginStyle {
    /// Reads the preview override `OMNIFOB_LOGIN_STYLE`, defaulting to `Compact`.
    pub(crate) fn current() -> Self {
        match std::env::var("OMNIFOB_LOGIN_STYLE")
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some(s) if s.eq_ignore_ascii_case("pixel") => Self::Pixel,
            Some(s) if s.eq_ignore_ascii_case("minimal") => Self::Minimal,
            _ => Self::Compact,
        }
    }
}

/// How `fob login` opens sign-in URLs on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// Show the screen without opening a browser; `Enter`/`o` opens on demand.
    Manual,
    /// Open the browser immediately and still render the URL + controls.
    Auto,
    /// Do not open a browser (`--no-browser`, SSH, container, or headless).
    NoBrowser,
}

impl OpenMode {
    pub(crate) fn resolve(no_browser: bool) -> Self {
        if no_browser || omnifob_core::oauth::browser_is_elsewhere() {
            return Self::NoBrowser;
        }
        if !interactive() {
            return Self::Auto;
        }
        match std::env::var("OMNIFOB_OPEN_BROWSER")
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some(s) if s.eq_ignore_ascii_case("auto") => Self::Auto,
            _ => Self::Manual,
        }
    }

    pub(crate) fn can_open(self) -> bool {
        !matches!(self, Self::NoBrowser)
    }
}

/// Context shown in the header of a sign-in screen.
#[derive(Debug, Clone)]
pub(crate) struct ScreenHeader {
    pub(crate) integration: String,
    pub(crate) provider: String,
    pub(crate) step: Option<String>,
}

/// Information rendered once a provider starts a browser or device sign-in.
#[derive(Debug, Clone)]
pub(crate) struct UrlPrompt {
    pub(crate) header: ScreenHeader,
    pub(crate) title: String,
    pub(crate) notes: Vec<String>,
    pub(crate) url: String,
    pub(crate) action_label: String,
    pub(crate) code: Option<String>,
    /// `true` when `url` already embeds `code` (e.g. AWS SSO `verification_uri_complete`).
    pub(crate) code_in_url: bool,
    /// `true` when pressing `d` can switch from loopback to cross-device sign-in.
    pub(crate) can_switch_device: bool,
    /// Plain-text title line used for non-interactive / agent stderr output.
    pub(crate) plain_title: String,
    /// Extra plain-text lines used for non-interactive / agent stderr output.
    pub(crate) plain_notes: Vec<String>,
}

/// Result of [`run_waiting`].
pub(crate) enum WaitOutcome<T> {
    Completed(anyhow::Result<T>),
    SwitchToDevice,
    Cancelled,
}

/// Result of [`prompt_input`].
pub(crate) enum InputOutcome {
    Submitted(String),
    Cancelled,
}

/// Palette abstraction supporting truecolor terminals, 16-color terminals, and `NO_COLOR`.
#[derive(Clone, Copy)]
struct Palette {
    styled: bool,
    truecolor: bool,
}

impl Palette {
    fn detect() -> Self {
        let styled = logging::colors_on_stderr();
        let truecolor = styled && supports_truecolor();
        Self { styled, truecolor }
    }

    fn reset(self) -> &'static str {
        if self.styled { "\x1b[0m" } else { "" }
    }

    fn bold(self) -> &'static str {
        if self.styled { "\x1b[1m" } else { "" }
    }

    fn underline(self) -> &'static str {
        if self.styled { "\x1b[4m" } else { "" }
    }

    fn link(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;96;165;250m"
        } else {
            "\x1b[94m"
        }
    }

    fn link_bright(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;125;211;252m"
        } else {
            "\x1b[96m"
        }
    }

    fn rule(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;90;98;112m"
        } else {
            "\x1b[2m"
        }
    }

    fn muted(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;148;163;184m"
        } else {
            "\x1b[2m"
        }
    }

    fn code(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;251;191;36m"
        } else {
            "\x1b[93m"
        }
    }

    fn ok(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;74;222;128m"
        } else {
            "\x1b[92m"
        }
    }

    fn warn(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;251;146;60m"
        } else {
            "\x1b[91m"
        }
    }

    fn accent(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;56;189;248m"
        } else {
            "\x1b[96m"
        }
    }

    fn key(self) -> &'static str {
        self.link()
    }
}

fn supports_truecolor() -> bool {
    if let Ok(v) = std::env::var("COLORTERM") {
        let lower = v.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return true;
        }
    }
    if std::env::var_os("WT_SESSION").is_some() {
        return true;
    }
    matches!(
        std::env::var("TERM_PROGRAM").ok().as_deref(),
        Some("vscode" | "iTerm.app" | "WezTerm" | "ghostty" | "Alacritty")
    )
}

fn rule_width() -> usize {
    terminal::size()
        .map(|(cols, _)| usize::from(cols).saturating_sub(2).clamp(40, 140))
        .unwrap_or(80)
}

fn osc8(url: &str, label: &str, styled: bool) -> String {
    if styled {
        format!("\x1b]8;;{url}\x1b\\{label}\x1b]8;;\x1b\\")
    } else {
        label.to_string()
    }
}

fn key_hint(p: Palette, key: &str, label: &str) -> String {
    format!(
        "{}{}{}{} {}{}{}",
        p.bold(),
        p.key(),
        key,
        p.reset(),
        p.muted(),
        label,
        p.reset()
    )
}

fn render_pixel_logo(p: Palette) -> String {
    const GRID: [&str; 10] = [
        "   ████   ",
        "  ██  ██  ",
        "  ██  ██  ",
        " ████████ ",
        "██████████",
        "████  ████",
        "████  ████",
        "██████████",
        " ████████ ",
        "  ██████  ",
    ];
    const PALETTE: [(u8, u8, u8); 10] = [
        (251, 191, 36),
        (251, 146, 60),
        (244, 114, 182),
        (192, 132, 252),
        (129, 140, 248),
        (96, 165, 250),
        (56, 189, 248),
        (34, 211, 238),
        (45, 212, 191),
        (52, 211, 153),
    ];

    let mut out = String::new();
    for y in (0..GRID.len()).step_by(2) {
        let top: Vec<char> = GRID[y].chars().collect();
        let bot: Vec<char> = GRID[y + 1].chars().collect();
        let (tr, tg, tb) = PALETTE[y];
        let (br, bg, bb) = PALETTE[y + 1];
        out.push(' ');
        for x in 0..top.len() {
            let t_on = top[x] == '█';
            let b_on = bot[x] == '█';
            match (t_on, b_on) {
                (true, true) if p.truecolor => {
                    out.push_str(&format!(
                        "\x1b[38;2;{tr};{tg};{tb};48;2;{br};{bg};{bb}m▀\x1b[0m"
                    ));
                }
                (true, false) if p.truecolor => {
                    out.push_str(&format!("\x1b[38;2;{tr};{tg};{tb}m▀\x1b[0m"));
                }
                (false, true) if p.truecolor => {
                    out.push_str(&format!("\x1b[38;2;{br};{bg};{bb}m▄\x1b[0m"));
                }
                (true, true) => out.push_str(&format!("{}█{}", p.accent(), p.reset())),
                (true, false) => out.push_str(&format!("{}▀{}", p.accent(), p.reset())),
                (false, true) => out.push_str(&format!("{}▄{}", p.accent(), p.reset())),
                (false, false) => out.push(' '),
            }
        }
        out.push('\n');
    }
    out
}

pub(crate) fn render_header(header: &ScreenHeader) -> String {
    let p = Palette::detect();
    let step_suffix = match &header.step {
        Some(step) => format!("  {}({step}){}", p.muted(), p.reset()),
        None => String::new(),
    };
    match LoginStyle::current() {
        LoginStyle::Pixel => {
            let logo = render_pixel_logo(p);
            format!(
                "\n{logo}\n{}fob{} {}·{} Sign in to {}{}{} {}({}){} {step_suffix}\n\n",
                p.bold(),
                p.reset(),
                p.muted(),
                p.reset(),
                p.bold(),
                header.integration,
                p.reset(),
                p.muted(),
                header.provider,
                p.reset(),
            )
            .replace(" \n\n", "\n\n")
        }
        LoginStyle::Compact => format!(
            "\n{}{}◆ fob{} {}·{} Sign in to {}{}{} {}({}){}{step_suffix}\n\n",
            p.bold(),
            p.accent(),
            p.reset(),
            p.muted(),
            p.reset(),
            p.bold(),
            header.integration,
            p.reset(),
            p.muted(),
            header.provider,
            p.reset(),
        ),
        LoginStyle::Minimal => match &header.step {
            Some(step) => format!("\n{}{step}{}\n\n", p.muted(), p.reset()),
            None => "\n".to_string(),
        },
    }
}

fn render_url_block(
    url: &str,
    target: &browser::Target,
    open_mode: OpenMode,
    open_key: &str,
    action_label: &str,
    allow_osc8_for_static: bool,
) -> String {
    let p = Palette::detect();
    let width = rule_width();
    let divider = format!("{}{}{}", p.rule(), "─".repeat(width), p.reset());
    let styled_url = format!("{}{}{url}{}", p.link(), p.underline(), p.reset());

    if !open_mode.can_open() {
        if allow_osc8_for_static && !target.custom && p.styled {
            let clickable = osc8(
                url,
                &format!(
                    "{}{}{}→ {action_label}{}",
                    p.bold(),
                    p.link_bright(),
                    p.underline(),
                    p.reset()
                ),
                true,
            );
            return format!(
                "{styled_url}\n\n{}Copy and paste the URL or click the link below:{}\n{divider}\n{clickable}\n{divider}\n",
                p.muted(),
                p.reset(),
            );
        }
        return format!("{styled_url}\n");
    }

    if target.custom {
        // Configured `[browsers]` entry: never wrap the banner in OSC 8,
        // because Ctrl+Click in VS Code / terminal emulators opens the OS
        // default browser instead of the integration's configured profile.
        let helper = format!(
            "{}Copy the URL above (for another PC), or open it in this integration's browser:{}",
            p.muted(),
            p.reset(),
        );
        let banner = format!(
            "{}{}→ Press {open_key} to open in {}{}",
            p.bold(),
            p.link_bright(),
            target.label,
            p.reset(),
        );
        format!("{styled_url}\n\n{helper}\n{divider}\n{banner}\n{divider}\n")
    } else {
        let helper = format!(
            "{}Copy the URL above, press {open_key}, or click the link below:{}",
            p.muted(),
            p.reset(),
        );
        let clickable = osc8(
            url,
            &format!(
                "{}{}{}→ {action_label}{}",
                p.bold(),
                p.link_bright(),
                p.underline(),
                p.reset()
            ),
            p.styled,
        );
        let banner = format!("{clickable}  {}({}){}", p.muted(), target.label, p.reset());
        format!("{styled_url}\n\n{helper}\n{divider}\n{banner}\n{divider}\n")
    }
}

fn render_code_block(code: &str, auto_copied: bool, code_in_url: bool, can_open: bool) -> String {
    let p = Palette::detect();
    let (heading, note) = if code_in_url {
        (
            "Confirm this code on the page:",
            format!(
                "  {}already included in the link above — verify it matches{}",
                p.muted(),
                p.reset()
            ),
        )
    } else if auto_copied {
        (
            "Enter this code on the page:",
            format!(
                "  {}✓{} {}copied to clipboard{}",
                p.ok(),
                p.reset(),
                p.muted(),
                p.reset()
            ),
        )
    } else if can_open {
        (
            "Enter this code on the page:",
            format!(
                "  {}copied when you open the browser, or press c{}",
                p.muted(),
                p.reset()
            ),
        )
    } else {
        (
            "Enter this code on the page:",
            format!("  {}press c to copy{}", p.muted(), p.reset()),
        )
    };
    format!(
        "\n{heading}\n\n  {}{}{code}{}{note}\n",
        p.bold(),
        p.code(),
        p.reset(),
    )
}

/// Prints a plain-text prompt for non-interactive runs (agents, scripts, tests).
fn print_plain_prompt(config: &Config, name: &str, prompt: &UrlPrompt, mode: OpenMode) {
    eprintln!("{}", prompt.plain_title);
    for note in &prompt.plain_notes {
        eprintln!("     {note}");
    }
    let short = prompt
        .url
        .split('?')
        .next()
        .unwrap_or(&prompt.url)
        .trim_start_matches("https://");
    let mut opened = false;
    match mode {
        OpenMode::Auto => match browser::open(config, name, &prompt.url) {
            Ok(place) => {
                opened = true;
                match place {
                    Some(place) => eprintln!("     opened {short} {place}"),
                    None => eprintln!("     opened {short}"),
                }
                // Agents and scripts read the URL from the output.
                if !interactive() {
                    eprintln!("     {}", prompt.url);
                }
            }
            Err(e) => {
                eprintln!("     could not open a browser ({e})");
                eprintln!("     {}", prompt.url);
            }
        },
        OpenMode::Manual | OpenMode::NoBrowser => {
            eprintln!("     {}", prompt.url);
        }
    }
    if let Some(code) = &prompt.code {
        let on_clipboard =
            !prompt.code_in_url && opened && agent::active() && clipboard::write(code).is_ok();
        let note = if on_clipboard {
            "  on the clipboard: paste it there"
        } else {
            ""
        };
        eprintln!("     code: {code}{note}");
    }
    eprintln!();
}

/// Marker error returned when the user explicitly cancels an interactive
/// sign-in (`Ctrl+C`, `Esc`, or `q`). `main` recognises it so the clean styled
/// cancellation line is not followed by a duplicate `fob: sign-in cancelled`.
#[derive(Debug)]
pub(crate) struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sign-in cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// Prints the styled cancellation line at an interactive terminal and returns
/// the [`Cancelled`] marker error.
pub(crate) fn cancelled() -> anyhow::Error {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✗{} {}Sign-in cancelled.{}\n",
            p.warn(),
            p.reset(),
            p.muted(),
            p.reset()
        );
    }
    Cancelled.into()
}

/// Prints a single cohesive sign-in confirmation line at an interactive
/// terminal, or the traditional plain `fob:` lines for scripts and agents.
pub(crate) fn print_signed_in(name: &str, detail: Option<&str>, plain_detail: Option<&str>) {
    if interactive() {
        let p = Palette::detect();
        match detail {
            Some(detail) => eprintln!(
                "{}✓{} Signed in to {}{name}{} {}— {detail}{}",
                p.ok(),
                p.reset(),
                p.bold(),
                p.reset(),
                p.muted(),
                p.reset(),
            ),
            None => eprintln!(
                "{}✓{} Signed in to {}{name}{}",
                p.ok(),
                p.reset(),
                p.bold(),
                p.reset(),
            ),
        }
    } else {
        if let Some(plain) = plain_detail {
            eprintln!("fob: {plain}");
        }
        eprintln!("fob: signed in to '{name}'");
    }
}

/// Prints the synced profile count cleanly.
pub(crate) fn print_synced(name: &str, count: usize) {
    let profiles = crate::profiles_count(count);
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✓{} Synced {}{profiles}{} {}for '{name}'{}",
            p.ok(),
            p.reset(),
            p.bold(),
            p.reset(),
            p.muted(),
            p.reset(),
        );
    } else {
        eprintln!("fob: {name}: {profiles}");
    }
}

/// Runs `fut` while animating a subtle single-line spinner on stderr when
/// running interactively, then clears the spinner line cleanly when done.
pub(crate) async fn with_spinner<T, Fut>(label: &str, fut: Fut) -> T
where
    Fut: Future<Output = T>,
{
    if !interactive() {
        return fut.await;
    }
    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let p = Palette::detect();
    let label = label.to_string();
    let mut fut = Box::pin(fut);
    let mut ticker = tokio::time::interval(Duration::from_millis(80));
    let mut frame: usize = 0;
    let mut drew = false;

    let result = loop {
        tokio::select! {
            res = &mut fut => break res,
            _ = ticker.tick() => {
                let spinner = format!(
                    "{}{}{}",
                    p.accent(),
                    SPINNER[frame % SPINNER.len()],
                    p.reset()
                );
                let mut err = std::io::stderr();
                let _ = write!(err, "\r\x1b[2K{spinner} {}{label}{}", p.muted(), p.reset());
                let _ = err.flush();
                drew = true;
                frame = frame.wrapping_add(1);
            }
        }
    };

    if drew {
        let mut err = std::io::stderr();
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
    }
    result
}

/// Prints a subtle progress/info note (e.g. saved client_id, switched flow).
pub(crate) fn print_note(message: &str) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}↻{} {}{message}{}\n",
            p.accent(),
            p.reset(),
            p.muted(),
            p.reset()
        );
    } else {
        eprintln!("fob: {message}");
    }
}

/// Prints the non-waiting layout for `fob login --start`.
pub(crate) fn print_start_screen(
    config: &Config,
    name: &str,
    prompt: &UrlPrompt,
    mode: OpenMode,
    expires_hm_utc: &str,
) {
    if !interactive() {
        print_plain_prompt(config, name, prompt, mode);
        eprintln!(
            "fob: then run `fob login {name} --wait`, before the code expires at {expires_hm_utc}"
        );
        return;
    }

    let p = Palette::detect();
    let target = browser::target(config, name);
    let mut auto_copied = false;
    let mut opened_note = None;

    if matches!(mode, OpenMode::Auto) {
        match browser::open(config, name, &prompt.url) {
            Ok(_) => {
                if let Some(code) = &prompt.code
                    && !prompt.code_in_url
                    && clipboard::write(code).is_ok()
                {
                    auto_copied = true;
                }
                opened_note = Some(format!("Opened in {}", target.label));
            }
            Err(e) => {
                opened_note = Some(format!("Could not open browser ({e})"));
            }
        }
    }

    eprint!("{}", render_header(&prompt.header));
    eprintln!("{}\n", prompt.title);
    for note in &prompt.notes {
        eprintln!("{}{note}{}", p.muted(), p.reset());
    }
    if !prompt.notes.is_empty() {
        eprintln!();
    }
    eprint!(
        "{}",
        render_url_block(
            &prompt.url,
            &target,
            OpenMode::NoBrowser,
            "Enter",
            &prompt.action_label,
            true,
        )
    );
    if let Some(code) = &prompt.code {
        eprint!(
            "{}",
            render_code_block(code, auto_copied, prompt.code_in_url, false)
        );
    }
    if let Some(note) = opened_note {
        eprintln!(
            "\n{}✓{} {}{note}{}",
            p.ok(),
            p.reset(),
            p.muted(),
            p.reset()
        );
    }
    eprintln!(
        "\n{}Then run{} {}fob login {name} --wait{} {}before the code expires at {expires_hm_utc}.{}\n",
        p.muted(),
        p.reset(),
        p.bold(),
        p.reset(),
        p.muted(),
        p.reset(),
    );
}

/// RAII guard that enters raw mode, hides the cursor, and always restores both
/// (clearing the temporary footer lines) on drop.
struct WaitingTermGuard {
    raw_enabled: bool,
    footer_rows: usize,
}

impl WaitingTermGuard {
    fn enter(footer_rows: usize) -> std::io::Result<Self> {
        let mut stderr = std::io::stderr();
        for _ in 0..footer_rows {
            writeln!(stderr)?;
        }
        stderr.flush()?;
        enable_raw_mode()?;
        let _ = write!(stderr, "\x1b[?25l");
        let _ = stderr.flush();
        Ok(Self {
            raw_enabled: true,
            footer_rows,
        })
    }
}

impl Drop for WaitingTermGuard {
    fn drop(&mut self) {
        if self.raw_enabled {
            let _ = disable_raw_mode();
        }
        let mut stderr = std::io::stderr();
        let rows = self.footer_rows;
        let _ = write!(stderr, "\x1b[{rows}A");
        for _ in 0..rows {
            let _ = write!(stderr, "\r\x1b[2K\n");
        }
        let _ = write!(stderr, "\x1b[{rows}A\x1b[?25h");
        let _ = stderr.flush();
    }
}

/// Action initiated by the user from the keyboard while waiting for sign-in.
enum UiAction {
    SwitchToDevice,
    Cancelled,
}

/// Runs a waiting browser/device sign-in (`login_fut`) paired with the
/// interactive terminal screen and single-key shortcuts.
pub(crate) async fn run_waiting<T, F, Fut>(
    config: &Config,
    name: &str,
    mode: OpenMode,
    start_login: F,
) -> WaitOutcome<T>
where
    F: FnOnce(Box<dyn FnOnce(UrlPrompt) + Send>) -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    if !interactive() {
        let config_for_plain = config.clone();
        let name_for_plain = name.to_string();
        let show: Box<dyn FnOnce(UrlPrompt) + Send> = Box::new(move |prompt| {
            print_plain_prompt(&config_for_plain, &name_for_plain, &prompt, mode);
        });
        return WaitOutcome::Completed(start_login(show).await);
    }

    let (prompt_tx, prompt_rx) = oneshot::channel::<UrlPrompt>();
    let show: Box<dyn FnOnce(UrlPrompt) + Send> = Box::new(move |prompt| {
        let _ = prompt_tx.send(prompt);
    });
    let mut login_fut = Box::pin(start_login(show));

    // Wait for the provider to produce the URL/code, or fail early.
    let prompt = tokio::select! {
        res = &mut login_fut => return WaitOutcome::Completed(res),
        received = prompt_rx => match received {
            Ok(prompt) => prompt,
            Err(_) => return WaitOutcome::Completed(login_fut.await),
        },
    };

    let p = Palette::detect();
    let targets = browser::targets(config, name);
    let target = &targets[0];
    let has_separate_code = prompt.code.is_some() && !prompt.code_in_url;

    // Auto-open if requested; copy separate device code only when we actually
    // open the browser on this machine.
    let mut initial_toast: Option<String> = None;
    let mut auto_opened = false;
    let mut auto_copied = false;
    if matches!(mode, OpenMode::Auto) {
        match browser::open_target(config, target, &prompt.url) {
            Ok(_) => {
                auto_opened = true;
                if let Some(code) = &prompt.code
                    && has_separate_code
                    && clipboard::write(code).is_ok()
                {
                    auto_copied = true;
                    initial_toast = Some(format!(
                        "{}✓{} {}Opened in {} · copied {code}{}",
                        p.ok(),
                        p.reset(),
                        p.muted(),
                        target.label,
                        p.reset()
                    ));
                } else {
                    initial_toast = Some(format!(
                        "{}✓{} {}Opened in {}{}",
                        p.ok(),
                        p.reset(),
                        p.muted(),
                        target.label,
                        p.reset()
                    ));
                }
            }
            Err(e) => {
                initial_toast = Some(format!(
                    "{}!{} {}Could not open browser ({e}){}",
                    p.warn(),
                    p.reset(),
                    p.muted(),
                    p.reset()
                ));
            }
        }
    }

    // Print the static upper portion of the screen.
    eprint!("{}", render_header(&prompt.header));
    eprintln!("{}", prompt.title);
    for note in &prompt.notes {
        eprintln!("{}{note}{}", p.muted(), p.reset());
    }
    eprintln!();
    eprint!(
        "{}",
        render_url_block(
            &prompt.url,
            target,
            mode,
            "Enter",
            &prompt.action_label,
            false,
        )
    );
    if let Some(code) = &prompt.code {
        eprint!(
            "{}",
            render_code_block(code, auto_copied, prompt.code_in_url, mode.can_open())
        );
    }
    let _ = std::io::stderr().flush();

    // Start the blocking raw-mode spinner + key listener.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_ui = Arc::clone(&stop);
    let (action_tx, action_rx) = oneshot::channel::<UiAction>();
    let config_ui = config.clone();
    let targets_ui = targets;
    let prompt_ui = prompt.clone();

    let ui_handle = tokio::task::spawn_blocking(move || {
        run_waiting_loop(
            &config_ui,
            &targets_ui,
            &prompt_ui,
            mode,
            auto_opened,
            initial_toast,
            &stop_ui,
            action_tx,
        );
    });

    let outcome = tokio::select! {
        res = &mut login_fut => {
            stop.store(true, Ordering::Relaxed);
            WaitOutcome::Completed(res)
        }
        action = action_rx => {
            // Drop login_fut before waiting on UI so any loopback TCP listener
            // closes immediately.
            drop(login_fut);
            match action {
                Ok(UiAction::SwitchToDevice) => WaitOutcome::SwitchToDevice,
                Ok(UiAction::Cancelled) | Err(_) => WaitOutcome::Cancelled,
            }
        }
    };

    let _ = ui_handle.await;
    outcome
}

#[allow(clippy::too_many_arguments)]
fn run_waiting_loop(
    config: &Config,
    targets: &[browser::Target],
    prompt: &UrlPrompt,
    mode: OpenMode,
    auto_opened: bool,
    mut toast: Option<String>,
    stop: &AtomicBool,
    action_tx: oneshot::Sender<UiAction>,
) {
    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let p = Palette::detect();
    let has_separate_code = prompt.code.is_some() && !prompt.code_in_url;
    let can_switch_browser = mode.can_open() && targets.len() > 1;
    let mut selected: usize = 0;
    let mut switched_browser = false;

    let mut hints = Vec::new();
    if mode.can_open() {
        let open_desc = if auto_opened {
            "re-open browser"
        } else if has_separate_code {
            "open & copy code"
        } else {
            "open browser"
        };
        let key = if auto_opened { "o" } else { "enter/o" };
        hints.push(key_hint(p, key, open_desc));
    }
    if can_switch_browser {
        hints.push(key_hint(p, "b", "browser"));
    }
    if has_separate_code {
        hints.push(key_hint(p, "u", "copy URL"));
        hints.push(key_hint(p, "c", "copy code"));
    } else {
        hints.push(key_hint(p, "c", "copy URL"));
    }
    if prompt.can_switch_device {
        hints.push(key_hint(p, "d", "other device"));
    }
    hints.push(key_hint(p, "ctrl+c", "cancel"));
    let hints_line = hints.join("   ");

    let Ok(_guard) = WaitingTermGuard::enter(3) else {
        return;
    };

    let mut toast_until = toast
        .as_ref()
        .map(|_| Instant::now() + Duration::from_secs(5));
    let mut frame: usize = 0;

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if toast_until.is_some_and(|until| Instant::now() >= until) {
            toast = None;
            toast_until = None;
        }

        let spinner = format!(
            "{}{}{}",
            p.accent(),
            SPINNER[frame % SPINNER.len()],
            p.reset()
        );
        let active_note = match &toast {
            Some(t) => Some(t.clone()),
            None if switched_browser => Some(format!(
                "{}↻{} {}Browser: {} (Enter to open){}",
                p.accent(),
                p.reset(),
                p.muted(),
                targets[selected].label,
                p.reset(),
            )),
            None => None,
        };
        let wait_line = match active_note {
            Some(note) => format!(
                "{spinner} {}Waiting for approval...{}   {note}",
                p.muted(),
                p.reset()
            ),
            None => format!(
                "{spinner} {}Waiting for approval...{}",
                p.muted(),
                p.reset()
            ),
        };

        let mut stderr = std::io::stderr();
        let _ = write!(
            stderr,
            "\x1b[3A\r\x1b[2K{wait_line}\n\r\x1b[2K\n\r\x1b[2K {hints_line}\n"
        );
        let _ = stderr.flush();

        if event::poll(Duration::from_millis(80)).unwrap_or(false)
            && let Ok(Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            })) = event::read()
        {
            match (code, modifiers) {
                (KeyCode::Char('c' | 'C'), m) if m.contains(KeyModifiers::CONTROL) => {
                    let _ = action_tx.send(UiAction::Cancelled);
                    return;
                }
                (KeyCode::Esc | KeyCode::Char('q' | 'Q'), KeyModifiers::NONE) => {
                    let _ = action_tx.send(UiAction::Cancelled);
                    return;
                }
                (KeyCode::Char('b' | 'B'), KeyModifiers::NONE) if can_switch_browser => {
                    selected = (selected + 1) % targets.len();
                    switched_browser = true;
                    toast = None;
                    toast_until = None;
                }
                (KeyCode::Enter | KeyCode::Char('o' | 'O'), KeyModifiers::NONE)
                    if mode.can_open() =>
                {
                    let target = &targets[selected];
                    match browser::open_target(config, target, &prompt.url) {
                        Ok(_) => {
                            if let Some(user_code) = &prompt.code
                                && has_separate_code
                                && clipboard::write(user_code).is_ok()
                            {
                                toast = Some(format!(
                                    "{}✓{} {}Opened in {} · copied {user_code}{}",
                                    p.ok(),
                                    p.reset(),
                                    p.muted(),
                                    target.label,
                                    p.reset()
                                ));
                            } else {
                                toast = Some(format!(
                                    "{}✓{} {}Opened in {}{}",
                                    p.ok(),
                                    p.reset(),
                                    p.muted(),
                                    target.label,
                                    p.reset()
                                ));
                            }
                        }
                        Err(e) => {
                            toast = Some(format!(
                                "{}!{} {}Could not open browser ({e}){}",
                                p.warn(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            ));
                        }
                    }
                    toast_until = Some(Instant::now() + Duration::from_secs(5));
                }
                (KeyCode::Char('c' | 'C'), KeyModifiers::NONE) => {
                    let (what, text) = if let Some(user_code) = &prompt.code
                        && has_separate_code
                    {
                        (format!("code {user_code}"), user_code.as_str())
                    } else {
                        ("URL".to_string(), prompt.url.as_str())
                    };
                    toast = Some(match clipboard::write(text) {
                        Ok(place) => format!(
                            "{}✓{} {}Copied {what} {place}{}",
                            p.ok(),
                            p.reset(),
                            p.muted(),
                            p.reset()
                        ),
                        Err(e) => format!(
                            "{}!{} {}Could not copy ({e}){}",
                            p.warn(),
                            p.reset(),
                            p.muted(),
                            p.reset()
                        ),
                    });
                    toast_until = Some(Instant::now() + Duration::from_secs(4));
                }
                (KeyCode::Char('u' | 'U'), KeyModifiers::NONE) if has_separate_code => {
                    toast = Some(match clipboard::write(&prompt.url) {
                        Ok(place) => format!(
                            "{}✓{} {}Copied URL {place} — then press c for code{}",
                            p.ok(),
                            p.reset(),
                            p.muted(),
                            p.reset()
                        ),
                        Err(e) => format!(
                            "{}!{} {}Could not copy ({e}){}",
                            p.warn(),
                            p.reset(),
                            p.muted(),
                            p.reset()
                        ),
                    });
                    toast_until = Some(Instant::now() + Duration::from_secs(5));
                }
                (KeyCode::Char('d' | 'D'), KeyModifiers::NONE) if prompt.can_switch_device => {
                    let _ = action_tx.send(UiAction::SwitchToDevice);
                    return;
                }
                _ => {}
            }
        }
        frame = frame.wrapping_add(1);
    }
}

/// Renders the upper section of a paste-code / paste-token sign-in screen and
/// opens the browser immediately if `mode` is `OpenMode::Auto`.
pub(crate) fn show_paste_screen(config: &Config, name: &str, prompt: &UrlPrompt, mode: OpenMode) {
    if !interactive() {
        print_plain_prompt(config, name, prompt, mode);
        return;
    }

    let p = Palette::detect();
    let target = browser::target(config, name);
    let mut opened_note = None;

    if matches!(mode, OpenMode::Auto) {
        match browser::open(config, name, &prompt.url) {
            Ok(_) => opened_note = Some((true, format!("Opened in {}", target.label))),
            Err(e) => opened_note = Some((false, format!("Could not open browser ({e})"))),
        }
    }

    eprint!("{}", render_header(&prompt.header));
    eprintln!("{}", prompt.title);
    for note in &prompt.notes {
        eprintln!("{}{note}{}", p.muted(), p.reset());
    }
    eprintln!();
    eprint!(
        "{}",
        render_url_block(
            &prompt.url,
            &target,
            mode,
            "Ctrl+O",
            &prompt.action_label,
            false,
        )
    );
    if let Some((ok, msg)) = opened_note {
        if ok {
            eprintln!("\n{}✓{} {}{msg}{}", p.ok(), p.reset(), p.muted(), p.reset());
        } else {
            eprintln!(
                "\n{}!{} {}{msg}{}",
                p.warn(),
                p.reset(),
                p.muted(),
                p.reset()
            );
        }
    }
    let _ = std::io::stderr().flush();
}

/// Options for [`prompt_input`].
pub(crate) struct InputOptions<'a> {
    pub(crate) label: &'a str,
    pub(crate) mask: bool,
    pub(crate) url: Option<&'a str>,
    pub(crate) open_mode: OpenMode,
    pub(crate) empty_reads_clipboard: bool,
}

/// RAII guard for inline raw-mode input with bracketed paste enabled.
struct InputTermGuard;

impl InputTermGuard {
    fn enter() -> std::io::Result<Self> {
        enable_raw_mode()?;
        let mut stderr = std::io::stderr();
        let _ = crossterm::execute!(stderr, EnableBracketedPaste);
        Ok(Self)
    }
}

impl Drop for InputTermGuard {
    fn drop(&mut self) {
        let mut stderr = std::io::stderr();
        let _ = crossterm::execute!(stderr, DisableBracketedPaste);
        let _ = disable_raw_mode();
    }
}

/// Styled inline text/secret prompt supporting `Ctrl+O` (open in configured
/// browser), `Ctrl+Y` (copy URL), bracketed paste, and masked dots.
pub(crate) fn prompt_input(
    config: &Config,
    name: &str,
    opts: &InputOptions<'_>,
) -> anyhow::Result<InputOutcome> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        bail!("no terminal to prompt for input");
    }

    let p = Palette::detect();
    let targets = browser::targets(config, name);
    let can_switch_browser = opts.url.is_some() && opts.open_mode.can_open() && targets.len() > 1;
    let mut selected: usize = 0;

    let mut shortcut_parts = Vec::new();
    if opts.url.is_some() && opts.open_mode.can_open() {
        shortcut_parts.push(key_hint(p, "ctrl+o", "open browser"));
    }
    if can_switch_browser {
        shortcut_parts.push(key_hint(p, "ctrl+b", "browser"));
    }
    if opts.url.is_some() {
        shortcut_parts.push(key_hint(p, "ctrl+y", "copy URL"));
    }
    if opts.empty_reads_clipboard {
        shortcut_parts.push(key_hint(p, "enter (empty)", "clipboard"));
    }
    shortcut_parts.push(key_hint(p, "ctrl+c", "cancel"));
    let shortcuts = shortcut_parts.join("   ");

    let mut stderr = std::io::stderr();
    writeln!(stderr, "\n{}\n", opts.label)?;
    stderr.flush()?;

    let _guard = InputTermGuard::enter()?;
    let mut buf: Vec<char> = Vec::new();

    let redraw = |buf: &[char], toast: Option<&str>| {
        let shown: String = if opts.mask {
            format!("{}{}{}", p.muted(), "•".repeat(buf.len()), p.reset())
        } else {
            buf.iter().collect()
        };
        let toast_part = match toast {
            Some(t) => format!("   {t}"),
            None => String::new(),
        };
        let cursor_col = 2 + buf.len();
        let mut err = std::io::stderr();
        let _ = write!(
            err,
            "\r\x1b[2K{}{}›{} {shown}{toast_part}\n\r\x1b[2K\n\r\x1b[2K {shortcuts}\x1b[2A\r\x1b[{cursor_col}C",
            p.bold(),
            p.accent(),
            p.reset(),
        );
        let _ = err.flush();
    };

    let finish_lines = || {
        let mut err = std::io::stderr();
        let _ = write!(err, "\n\r\x1b[2K\n\r\x1b[2K\x1b[1A\r");
        let _ = err.flush();
    };

    redraw(&buf, None);

    loop {
        match event::read()? {
            Event::Paste(text) => {
                for ch in text.chars() {
                    if !ch.is_control() {
                        buf.push(ch);
                    }
                }
                redraw(&buf, None);
            }
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            }) => match (code, modifiers) {
                (KeyCode::Char('c' | 'C' | 'd' | 'D'), m) if m.contains(KeyModifiers::CONTROL) => {
                    finish_lines();
                    return Ok(InputOutcome::Cancelled);
                }
                (KeyCode::Esc, KeyModifiers::NONE) => {
                    finish_lines();
                    return Ok(InputOutcome::Cancelled);
                }
                (KeyCode::Enter, _) => {
                    finish_lines();
                    let value: String = buf.into_iter().collect();
                    return Ok(InputOutcome::Submitted(value.trim().to_string()));
                }
                (KeyCode::Char('b' | 'B'), m)
                    if m.contains(KeyModifiers::CONTROL) && can_switch_browser =>
                {
                    selected = (selected + 1) % targets.len();
                    let toast = format!(
                        "{}↻{} {}Browser: {} (Ctrl+O to open){}",
                        p.accent(),
                        p.reset(),
                        p.muted(),
                        targets[selected].label,
                        p.reset()
                    );
                    redraw(&buf, Some(&toast));
                }
                (KeyCode::Char('o' | 'O'), m)
                    if m.contains(KeyModifiers::CONTROL) && opts.open_mode.can_open() =>
                {
                    if let Some(url) = opts.url {
                        let target = &targets[selected];
                        let toast = match browser::open_target(config, target, url) {
                            Ok(_) => format!(
                                "{}✓{} {}Opened in {}{}",
                                p.ok(),
                                p.reset(),
                                p.muted(),
                                target.label,
                                p.reset()
                            ),
                            Err(e) => format!(
                                "{}!{} {}Could not open browser ({e}){}",
                                p.warn(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            ),
                        };
                        redraw(&buf, Some(&toast));
                    }
                }
                (KeyCode::Char('y' | 'Y'), m) if m.contains(KeyModifiers::CONTROL) => {
                    if let Some(url) = opts.url {
                        let toast = match clipboard::write(url) {
                            Ok(place) => format!(
                                "{}✓{} {}Copied URL {place}{}",
                                p.ok(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            ),
                            Err(e) => format!(
                                "{}!{} {}Could not copy ({e}){}",
                                p.warn(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            ),
                        };
                        redraw(&buf, Some(&toast));
                    }
                }
                (KeyCode::Char('u' | 'U'), m) if m.contains(KeyModifiers::CONTROL) => {
                    buf.clear();
                    redraw(&buf, None);
                }
                (KeyCode::Backspace, _) => {
                    if buf.pop().is_some() {
                        redraw(&buf, None);
                    }
                }
                (KeyCode::Char(c), m)
                    if !m.contains(KeyModifiers::CONTROL) && !m.contains(KeyModifiers::ALT) =>
                {
                    buf.push(c);
                    redraw(&buf, None);
                }
                _ => {}
            },
            _ => {}
        }
    }
}
