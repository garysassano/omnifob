//! Terminal layout and interactive controls for `fob login`.
//!
//! At an interactive human terminal, sign-ins render a compact card with
//! aligned Link, Code, and Browser rows and inline copy/open/switch actions.
//! Single letters act, the same on every screen: `o` opens in the selected
//! browser, `b` switches between configured `[browsers]` and the system
//! default, `c` copies the link and `x` the code (with inline `✓ Copied`
//! feedback), `v` shows and hides a shortened URL in full, `d` switches between
//! signing in on this machine and from another device, in place, and `q`,
//! `Esc` and `Ctrl+C` cancel. Where a token or code is pasted into an input
//! box, a paste is told apart from a key press, and the letters act while the
//! box is empty (see [`prompt_input`]).
//!
//! When running under a coding agent, in a script/pipe, or with `NO_COLOR`,
//! output stays plain text with no ANSI escapes, OSC 8 hyperlinks, or raw-mode
//! prompts.

use std::cell::{Cell, RefCell};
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
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use dialoguer::console::{measure_text_width, truncate_str};
use omnifob_core::Config;
use tokio::sync::oneshot;

use crate::ui::{Palette, cancelled, card_width, fit, fit_end, key_hint, terminal_cols};
use crate::{agent, browser, clipboard, interactive};

/// What a sign-in screen says when it is cancelled.
pub(crate) const SIGN_IN_CANCELLED: &str = "Sign-in cancelled.";

/// How `fob login` opens sign-in URLs on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// Show the card without opening a browser; `o` opens on demand.
    Manual,
    /// Open the browser straight away, for agents and scripts, which print
    /// plain text and cannot press a key.
    Auto,
    /// Do not open a browser (`--no-browser`, SSH, container, or headless).
    NoBrowser,
}

impl OpenMode {
    pub(crate) fn resolve(no_browser: bool) -> Self {
        if no_browser || omnifob_core::oauth::browser_is_elsewhere() {
            return Self::NoBrowser;
        }
        if interactive() {
            Self::Manual
        } else {
            Self::Auto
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
    pub(crate) code: Option<String>,
    /// `true` when `url` already embeds `code` (e.g. AWS SSO `verification_uri_complete`).
    pub(crate) code_in_url: bool,
    /// The other way to sign in that `d` switches to, if there is one.
    pub(crate) switch: Option<SwitchTo>,
    /// Plain-text title line used for non-interactive / agent stderr output.
    pub(crate) plain_title: String,
    /// Extra plain-text lines used for non-interactive / agent stderr output.
    pub(crate) plain_notes: Vec<String>,
}

/// The way to sign in that `d` switches to, from the other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwitchTo {
    /// Approving on any device, with a code.
    OtherDevice,
    /// Approving in a browser on this machine.
    ThisMachine,
}

impl SwitchTo {
    fn hint(self) -> &'static str {
        match self {
            Self::OtherDevice => "other device",
            Self::ThisMachine => "this machine",
        }
    }
}

/// What the screens of one sign-in share, so that switching to the other way
/// to sign in redraws the screen in place and keeps the selected browser.
#[derive(Default)]
pub(crate) struct Screen {
    /// Widths of the lines above the cursor that belong to the screen shown
    /// last. Widths rather than rows, since a resized terminal wraps anew.
    lines: RefCell<Vec<usize>>,
    /// The next screen replaces the one shown last.
    replace: Cell<bool>,
    /// Index of the selected browser in [`browser::targets`].
    browser: Cell<usize>,
}

impl Screen {
    /// Prints the lines above the card, in place of the previous screen after
    /// a switch.
    fn print_intro(&self, prompt: &UrlPrompt) {
        let p = Palette::detect();
        let mut intro = render_header(&prompt.header);
        intro.push_str(&format!("  {}\n", prompt.title));
        for note in &prompt.notes {
            intro.push_str(&format!("  {}{note}{}\n", p.muted(), p.reset()));
        }
        intro.push('\n');

        let shown = self
            .lines
            .replace(intro.lines().map(measure_text_width).collect());
        let erase = if self.replace.take() {
            format!("\x1b[{}A\r\x1b[J", rows_of(&shown, terminal_cols()))
        } else {
            String::new()
        };
        let mut err = std::io::stderr();
        let _ = write!(err, "{erase}{intro}");
        let _ = err.flush();
    }

    /// Has the next screen replace this one, which put `lines` more lines
    /// under its intro.
    fn switch(&self, lines: impl IntoIterator<Item = usize>) {
        self.lines.borrow_mut().extend(lines);
        self.replace.set(true);
    }
}

/// Rows that lines of these widths take on a terminal of `cols` columns.
fn rows_of(widths: &[usize], cols: usize) -> usize {
    widths.iter().map(|w| w.div_ceil(cols).max(1)).sum()
}

/// Result of [`run_waiting`].
pub(crate) enum WaitOutcome<T> {
    Completed(anyhow::Result<T>),
    /// `d` was pressed: sign in the other way ([`UrlPrompt::switch`]).
    Switch,
    Cancelled,
}

/// Marker error of [`prompt_input`] when `d` asks to sign in the other
/// way ([`InputOptions::switch`]).
#[derive(Debug)]
pub(crate) struct Switched;

impl std::fmt::Display for Switched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("switched to the other way to sign in")
    }
}

impl std::error::Error for Switched {}

fn osc8(url: &str, label: &str, styled: bool) -> String {
    if styled {
        format!("\x1b]8;;{url}\x1b\\{label}\x1b]8;;\x1b\\")
    } else {
        label.to_string()
    }
}

/// Renders a compact inline action pill such as `[c] Copy link` or `✓ Copied`.
fn button(p: Palette, key: &str, label: &str) -> String {
    format!(
        "{}[{}{}{}{key}{}{}] {label}{}",
        p.muted(),
        p.reset(),
        p.bold(),
        p.key(),
        p.reset(),
        p.muted(),
        p.reset(),
    )
}

fn primary_button(p: Palette, key: &str, label: &str) -> String {
    format!(
        "{}{}[{key}] {label}{}",
        p.bold(),
        p.link_bright(),
        p.reset(),
    )
}

fn copied_badge(p: Palette) -> String {
    format!("{}{}✓ Copied{}", p.bold(), p.ok(), p.reset())
}

/// Truncates `text` to at most `width` terminal columns, the trailing `…`
/// included, so a wide character counts for the two columns it takes.
fn truncate_width(text: &str, width: usize) -> (String, bool) {
    if measure_text_width(text) <= width {
        return (text.to_string(), false);
    }
    (truncate_str(text, width, "…").into_owned(), true)
}

/// Formats `url` compactly for the card's Link row, hiding long OAuth query
/// strings while keeping short clean URLs (such as `https://github.com/login/device`)
/// intact. Returns `(display_text, was_shortened)`.
pub(crate) fn shorten_url(url: &str, max_chars: usize) -> (String, bool) {
    if !url.contains('?') && measure_text_width(url) <= max_chars {
        return (url.to_string(), false);
    }
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    if let Some((base, _query)) = stripped.split_once('?') {
        let base = base.trim_end_matches('/');
        if measure_text_width(base) < max_chars {
            return (format!("{base}…"), true);
        }
        return truncate_width(base, max_chars);
    }
    let (short, _) = truncate_width(stripped, max_chars);
    (short, true)
}

fn pad_to(text: &str, width: usize) -> String {
    " ".repeat(width.saturating_sub(measure_text_width(text)))
}

/// The line above a sign-in screen: `◆ fob · Sign in to acme (GitHub)`.
pub(crate) fn render_header(header: &ScreenHeader) -> String {
    let p = Palette::detect();
    let step_suffix = match &header.step {
        Some(step) => format!("  {}({step}){}", p.muted(), p.reset()),
        None => String::new(),
    };
    format!(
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
    )
}

/// Live state for rendering the compact Link / Code / Browser card.
struct CardState<'a> {
    url: &'a str,
    code: Option<&'a str>,
    code_in_url: bool,
    target: Option<&'a browser::Target>,
    can_switch_browser: bool,
    url_expanded: bool,
    link_copied: bool,
    code_copied: bool,
}

/// Builds the lines of the compact Link / Code / Browser card, each of which
/// takes a single row on a terminal of `cols` columns.
fn render_card_lines(p: Palette, state: &CardState<'_>, cols: usize) -> Vec<String> {
    let divider = format!(
        "  {}{}{}",
        p.rule(),
        "─".repeat(card_width(cols)),
        p.reset()
    );

    let copy_link = button(p, "c", "Copy link");
    let full_url = format!(
        "  {}",
        button(
            p,
            "v",
            if state.url_expanded {
                "Hide URL"
            } else {
                "Full URL"
            }
        )
    );
    let open_label = if state.code.is_some() && !state.code_in_url {
        "Open & copy code"
    } else {
        "Open"
    };
    let browser_actions = match state.target {
        Some(_) if state.can_switch_browser => format!(
            "{}  {}",
            button(p, "b", "Switch"),
            primary_button(p, "o", open_label)
        ),
        Some(_) => primary_button(p, "o", open_label),
        None => String::new(),
    };

    // Layout: `  <label 8>  <value value_col>  <actions>`. The prefix is
    // 12 columns; the value takes what the widest actions leave, whether or
    // not they are shown now, so the columns stay put between redraws.
    let actions = (measure_text_width(&copy_link) + measure_text_width(&full_url))
        .max(measure_text_width(&browser_actions));
    let value_col = cols.saturating_sub(12 + 2 + actions).clamp(12, 44);

    let mut lines = Vec::with_capacity(5);
    lines.push(divider.clone());

    // 1. Link row
    let (display_url, was_shortened) = shorten_url(state.url, value_col);
    let link_pad = pad_to(&display_url, value_col);
    let allow_osc8 = p.styled && state.target.is_none_or(|t| !t.custom);
    let rendered_url = if allow_osc8 {
        osc8(
            state.url,
            &format!("{}{}{display_url}{}", p.link(), p.underline(), p.reset()),
            true,
        )
    } else {
        format!("{}{}{display_url}{}", p.link(), p.underline(), p.reset())
    };
    let link_copy_btn = if state.link_copied {
        copied_badge(p)
    } else {
        copy_link
    };
    let expand_part = if was_shortened {
        full_url
    } else {
        String::new()
    };
    lines.push(format!(
        "  {}Link    {}  {rendered_url}{link_pad}  {link_copy_btn}{expand_part}",
        p.muted(),
        p.reset(),
    ));

    // 2. Code row (device flows)
    if let Some(code) = state.code {
        let code_pad = pad_to(code, value_col);
        let code_action = if state.code_in_url {
            format!("{}included in link{}", p.muted(), p.reset())
        } else if state.code_copied {
            copied_badge(p)
        } else {
            button(p, "x", "Copy code")
        };
        lines.push(format!(
            "  {}Code    {}  {}{}{code}{}{code_pad}  {code_action}",
            p.muted(),
            p.reset(),
            p.bold(),
            p.code(),
            p.reset(),
        ));
    }

    // 3. Browser row (when opening locally is available)
    if let Some(target) = state.target {
        let (browser_text, _) = truncate_width(&target.label, value_col);
        let browser_pad = pad_to(&browser_text, value_col);
        lines.push(format!(
            "  {}Browser {}  {}{browser_text}{}{browser_pad}  {browser_actions}",
            p.muted(),
            p.reset(),
            p.bold(),
            p.reset(),
        ));
    }

    lines.push(divider);
    lines.iter().map(|line| fit(line, cols)).collect()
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

/// Prints that an existing working sign-in was kept instead of signing in
/// again: styled `login_ui` lines at an interactive terminal, or the plain
/// `fob:` line for scripts and agents.
pub(crate) fn print_kept_sign_in(name: &str, detail: &str) {
    if interactive() {
        let p = Palette::detect();
        let detail = kept_sign_in_detail(detail);
        if detail.is_empty() {
            eprintln!(
                "{}·{} Already signed in to {}{name}{}",
                p.muted(),
                p.reset(),
                p.bold(),
                p.reset(),
            );
        } else {
            eprintln!(
                "{}·{} Already signed in to {}{name}{} {}— {detail}{}",
                p.muted(),
                p.reset(),
                p.bold(),
                p.reset(),
                p.muted(),
                p.reset(),
            );
        }
        eprintln!("  {}Use --force to sign in again{}", p.muted(), p.reset());
    } else {
        eprintln!("fob: kept the sign-in of '{name}' ({detail}); --force signs in again");
    }
}

fn kept_sign_in_detail(detail: &str) -> &str {
    detail
        .strip_prefix("signed in as ")
        .unwrap_or(detail)
        .trim()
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

/// Prints a sign-out outcome cleanly at an interactive terminal, or plain
/// `fob:` lines for scripts and agents.
pub(crate) fn print_signed_out(
    name: &str,
    acted: bool,
    detail: Option<&str>,
    plain_lines: &[String],
    plain_detail: Option<&str>,
) {
    if interactive() {
        let p = Palette::detect();
        if acted {
            match detail {
                Some(detail) => eprintln!(
                    "{}✓{} Signed out of {}{name}{} {}— {detail}{}",
                    p.ok(),
                    p.reset(),
                    p.bold(),
                    p.reset(),
                    p.muted(),
                    p.reset(),
                ),
                None => eprintln!(
                    "{}✓{} Signed out of {}{name}{}",
                    p.ok(),
                    p.reset(),
                    p.bold(),
                    p.reset(),
                ),
            }
        } else {
            eprintln!("{}· Already signed out of {name}{}", p.muted(), p.reset());
        }
    } else {
        for line in plain_lines {
            eprintln!("fob: {line}");
        }
        if acted {
            match plain_detail {
                Some(detail) => eprintln!("fob: signed out of '{name}' ({detail})"),
                None => eprintln!("fob: signed out of '{name}'"),
            }
        } else {
            eprintln!("fob: already signed out of '{name}'");
        }
    }
}

/// Prints a per-integration sign-out failure during `fob logout --all`.
pub(crate) fn print_sign_out_failed(name: &str, err: &anyhow::Error) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✗{} Could not sign out of {}{name}{} {}— {err:#}{}",
            p.warn(),
            p.reset(),
            p.bold(),
            p.reset(),
            p.muted(),
            p.reset(),
        );
    } else {
        eprintln!("fob: signing out of '{name}': {err:#}");
    }
}

/// Prints the integration addition confirmation cleanly at an interactive
/// terminal, or a plain `fob:` line for scripts and agents.
pub(crate) fn print_added(name: &str, provider: &str, kind: &str, path: &std::path::Path) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✓{} Added integration {}{name}{} {}— {provider}{}",
            p.ok(),
            p.reset(),
            p.bold(),
            p.reset(),
            p.muted(),
            p.reset(),
        );
    } else {
        eprintln!("fob: added '{name}' ({kind}) to {}", path.display());
    }
}

/// Prints the follow-up sign-in hint after `fob add` when not signing in now.
pub(crate) fn print_login_hint(name: &str) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "  {}Run `fob login {name}` when ready to sign in{}",
            p.muted(),
            p.reset(),
        );
    } else {
        eprintln!("fob: run `fob login {name}` to sign in");
    }
}

/// Prints the integration removal confirmation cleanly at an interactive
/// terminal, or a plain `fob:` line for scripts and agents.
pub(crate) fn print_removed(name: &str, path: &std::path::Path) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✓{} Removed integration {}{name}{}",
            p.ok(),
            p.reset(),
            p.bold(),
            p.reset(),
        );
    } else {
        eprintln!("fob: removed integration '{name}' from {}", path.display());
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
            biased;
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

    eprint!("{}", render_header(&prompt.header));
    eprintln!("{}\n", prompt.title);
    for note in &prompt.notes {
        eprintln!("{}{note}{}", p.muted(), p.reset());
    }
    if !prompt.notes.is_empty() {
        eprintln!();
    }
    let width = card_width(terminal_cols());
    let divider = format!("  {}{}{}", p.rule(), "─".repeat(width), p.reset());
    eprintln!("{divider}");
    eprintln!(
        "  {}Link{}  {}{}{}{}",
        p.muted(),
        p.reset(),
        p.link(),
        p.underline(),
        prompt.url,
        p.reset(),
    );
    if let Some(code) = &prompt.code {
        let note = if prompt.code_in_url {
            format!("  {}included in link{}", p.muted(), p.reset())
        } else {
            String::new()
        };
        eprintln!(
            "  {}Code{}  {}{}{code}{}{note}",
            p.muted(),
            p.reset(),
            p.bold(),
            p.code(),
            p.reset(),
        );
    }
    eprintln!("{divider}");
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

/// RAII guard that enters raw mode, hides the cursor, and on drop clears the
/// live footer lines (leaving the final rendered card intact in scrollback) and
/// always restores cursor + raw mode.
struct WaitingTermGuard {
    raw_enabled: bool,
    footer_rows: usize,
}

impl WaitingTermGuard {
    fn enter(total_rows: usize, footer_rows: usize) -> std::io::Result<Self> {
        let mut stderr = std::io::stderr();
        for _ in 0..total_rows {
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
        // Leave one clean blank line after the bottom border of the card.
        let up = rows.saturating_sub(1);
        if up > 0 {
            let _ = write!(stderr, "\x1b[{up}A");
        }
        let _ = write!(stderr, "\x1b[?25h");
        let _ = stderr.flush();
    }
}

/// Action initiated by the user from the keyboard while waiting for sign-in.
enum UiAction {
    Switch,
    Cancelled,
}

/// How the waiting screen was left.
struct WaitingEnd {
    /// Index of the selected browser.
    browser: usize,
    /// Widths of the lines between the intro and the cursor.
    lines: Vec<usize>,
}

/// Runs a waiting browser/device sign-in (`login_fut`) paired with the
/// interactive compact card and single-key shortcuts.
pub(crate) async fn run_waiting<T, F, Fut>(
    config: &Config,
    name: &str,
    mode: OpenMode,
    screen: &Screen,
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

    // Wait for the provider to produce the URL/code, or fail early. After a
    // switch the previous screen stays until then.
    let started = async {
        tokio::select! {
            res = &mut login_fut => Err(res),
            received = prompt_rx => Ok(received),
        }
    };
    let started = if screen.replace.get() {
        with_spinner("Switching...", started).await
    } else {
        started.await
    };
    let prompt = match started {
        Ok(Ok(prompt)) => prompt,
        Ok(Err(_)) => return WaitOutcome::Completed(login_fut.await),
        Err(res) => return WaitOutcome::Completed(res),
    };

    let targets = browser::targets(config, name);
    screen.print_intro(&prompt);

    // Start the blocking raw-mode live card + spinner + key listener.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_ui = Arc::clone(&stop);
    let (action_tx, action_rx) = oneshot::channel::<UiAction>();
    let config_ui = config.clone();
    let targets_ui = targets;
    let prompt_ui = prompt.clone();
    let selected = screen.browser.get();

    let ui_handle = tokio::task::spawn_blocking(move || {
        run_waiting_loop(
            &config_ui,
            &targets_ui,
            &prompt_ui,
            mode,
            selected,
            &stop_ui,
            action_tx,
        )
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
                Ok(UiAction::Switch) => WaitOutcome::Switch,
                Ok(UiAction::Cancelled) | Err(_) => WaitOutcome::Cancelled,
            }
        }
    };

    if let Ok(Some(end)) = ui_handle.await
        && matches!(outcome, WaitOutcome::Switch)
    {
        screen.browser.set(end.browser);
        screen.switch(end.lines);
    }
    outcome
}

/// Widths of the lines that show `url` in full above the card: the URL and a
/// blank line.
fn url_lines(url: &str) -> [usize; 2] {
    [2 + measure_text_width(url), 0]
}

/// Shows or hides `url` in full above a live block of `block` rows, with the
/// cursor `down` rows under the block's top, and leaves the cursor under an
/// empty block for the next draw.
fn toggle_url(p: Palette, url: &str, expanded: &mut bool, down: usize, block: usize) {
    let mut up = down;
    if *expanded {
        up += rows_of(&url_lines(url), terminal_cols());
    }
    let mut redraw = format!("\x1b[{up}A\r\x1b[J");
    *expanded = !*expanded;
    if *expanded {
        redraw.push_str(&format!(
            "  {}{}{url}{}\r\n\r\n",
            p.link(),
            p.underline(),
            p.reset(),
        ));
    }
    redraw.push_str(&"\r\n".repeat(block));
    let mut err = std::io::stderr();
    let _ = write!(err, "{redraw}");
    let _ = err.flush();
}

/// Draws the card and handles keys until `stop` or an action that ends the
/// screen. `None` when the terminal cannot be set up.
fn run_waiting_loop(
    config: &Config,
    targets: &[browser::Target],
    prompt: &UrlPrompt,
    mode: OpenMode,
    mut selected: usize,
    stop: &AtomicBool,
    action_tx: oneshot::Sender<UiAction>,
) -> Option<WaitingEnd> {
    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    const FOOTER_ROWS: usize = 4; // blank + spinner + blank + hints

    let p = Palette::detect();
    let has_separate_code = prompt.code.is_some() && !prompt.code_in_url;
    let can_switch_browser = mode.can_open() && targets.len() > 1;
    let mut url_expanded = false;
    let mut link_copied_until: Option<Instant> = None;
    let mut code_copied_until: Option<Instant> = None;
    let mut toast: Option<String> = None;
    let mut toast_until: Option<Instant> = None;

    let initial_card = render_card_lines(
        p,
        &CardState {
            url: &prompt.url,
            code: prompt.code.as_deref(),
            code_in_url: prompt.code_in_url,
            target: mode.can_open().then(|| &targets[selected]),
            can_switch_browser,
            url_expanded,
            link_copied: false,
            code_copied: false,
        },
        terminal_cols(),
    );
    let card_rows = initial_card.len();
    let total_rows = card_rows + FOOTER_ROWS;

    // The full URL and a blank line go above the card while shown.
    let end = |browser: usize, url_expanded: bool| {
        // The card and the blank line the guard leaves under it.
        let mut lines = vec![0; card_rows + 1];
        if url_expanded {
            lines.extend(url_lines(&prompt.url));
        }
        Some(WaitingEnd { browser, lines })
    };

    let _guard = WaitingTermGuard::enter(total_rows, FOOTER_ROWS).ok()?;

    let mut frame: usize = 0;

    loop {
        if stop.load(Ordering::Relaxed) {
            return end(selected, url_expanded);
        }
        let now = Instant::now();
        if toast_until.is_some_and(|until| now >= until) {
            toast = None;
            toast_until = None;
        }
        if link_copied_until.is_some_and(|until| now >= until) {
            link_copied_until = None;
        }
        if code_copied_until.is_some_and(|until| now >= until) {
            code_copied_until = None;
        }

        let cols = terminal_cols();
        let card = render_card_lines(
            p,
            &CardState {
                url: &prompt.url,
                code: prompt.code.as_deref(),
                code_in_url: prompt.code_in_url,
                target: mode.can_open().then(|| &targets[selected]),
                can_switch_browser,
                url_expanded,
                link_copied: link_copied_until.is_some(),
                code_copied: code_copied_until.is_some(),
            },
            cols,
        );

        let mut hints = Vec::new();
        if let Some(switch) = prompt.switch {
            hints.push(key_hint(p, "d", switch.hint()));
        }
        hints.push(key_hint(p, "Ctrl+C / q", "cancel"));
        let hints_line = fit(&format!("  {}", hints.join("   ")), cols);

        let spinner = format!(
            "{}{}{}",
            p.accent(),
            SPINNER[frame % SPINNER.len()],
            p.reset()
        );
        let wait_line = match &toast {
            Some(t) => format!(
                "  {spinner} {}Waiting for approval...{}   {t}",
                p.muted(),
                p.reset()
            ),
            None => format!(
                "  {spinner} {}Waiting for approval...{}",
                p.muted(),
                p.reset()
            ),
        };
        let wait_line = fit(&wait_line, cols);

        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "\x1b[{total_rows}A");
        for line in &card {
            let _ = write!(stderr, "\r\x1b[2K{line}\n");
        }
        let _ = write!(
            stderr,
            "\r\x1b[2K\n\r\x1b[2K{wait_line}\n\r\x1b[2K\n\r\x1b[2K{hints_line}\n"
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
                    return end(selected, url_expanded);
                }
                (
                    KeyCode::Esc | KeyCode::Char('q' | 'Q'),
                    KeyModifiers::NONE | KeyModifiers::SHIFT,
                ) => {
                    let _ = action_tx.send(UiAction::Cancelled);
                    return end(selected, url_expanded);
                }
                (KeyCode::Char('b' | 'B'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if can_switch_browser =>
                {
                    selected = (selected + 1) % targets.len();
                    toast = None;
                    toast_until = None;
                }
                (
                    KeyCode::Enter | KeyCode::Char('o' | 'O'),
                    KeyModifiers::NONE | KeyModifiers::SHIFT,
                ) if mode.can_open() => {
                    let target = &targets[selected];
                    match browser::open_target(config, target, &prompt.url) {
                        Ok(_) => {
                            if let Some(user_code) = &prompt.code
                                && has_separate_code
                                && clipboard::write(user_code).is_ok()
                            {
                                code_copied_until = Some(Instant::now() + Duration::from_secs(4));
                            }
                            toast = Some(format!(
                                "{}✓{} {}Opened in {}{}",
                                p.ok(),
                                p.reset(),
                                p.muted(),
                                target.label,
                                p.reset()
                            ));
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
                (KeyCode::Char('x' | 'X'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if has_separate_code =>
                {
                    if let Some(user_code) = &prompt.code {
                        match clipboard::write(user_code) {
                            Ok(_) => {
                                code_copied_until = Some(Instant::now() + Duration::from_secs(3));
                            }
                            Err(e) => {
                                toast = Some(format!(
                                    "{}!{} {}Could not copy ({e}){}",
                                    p.warn(),
                                    p.reset(),
                                    p.muted(),
                                    p.reset()
                                ));
                                toast_until = Some(Instant::now() + Duration::from_secs(4));
                            }
                        }
                    }
                }
                (KeyCode::Char('c' | 'C'), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                    match clipboard::write(&prompt.url) {
                        Ok(_) => {
                            link_copied_until = Some(Instant::now() + Duration::from_secs(3));
                        }
                        Err(e) => {
                            toast = Some(format!(
                                "{}!{} {}Could not copy ({e}){}",
                                p.warn(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            ));
                            toast_until = Some(Instant::now() + Duration::from_secs(4));
                        }
                    }
                }
                (KeyCode::Char('v' | 'V'), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                    toggle_url(p, &prompt.url, &mut url_expanded, total_rows, total_rows);
                }
                (KeyCode::Char('d' | 'D'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if prompt.switch.is_some() =>
                {
                    let _ = action_tx.send(UiAction::Switch);
                    return end(selected, url_expanded);
                }
                _ => {}
            }
        }
        frame = frame.wrapping_add(1);
    }
}

/// Renders the header + instructions for a paste-code / paste-token sign-in
/// screen. The interactive compact card itself is drawn inside [`prompt_input`],
/// so its keys update the card in place right above the input line.
pub(crate) fn show_paste_screen(
    config: &Config,
    name: &str,
    prompt: &UrlPrompt,
    mode: OpenMode,
    screen: &Screen,
) {
    if interactive() {
        screen.print_intro(prompt);
    } else {
        print_plain_prompt(config, name, prompt, mode);
    }
}

/// Options for [`prompt_input`].
pub(crate) struct InputOptions<'a> {
    pub(crate) label: &'a str,
    pub(crate) mask: bool,
    pub(crate) url: Option<&'a str>,
    pub(crate) show_card: bool,
    pub(crate) open_mode: OpenMode,
    pub(crate) empty_reads_clipboard: bool,
    /// The other way to sign in that `d` switches to, with the screen
    /// [`show_paste_screen`] printed.
    pub(crate) switch: Option<(SwitchTo, &'a Screen)>,
    /// When to stop waiting for input.
    pub(crate) deadline: Option<Instant>,
}

/// The most characters the box takes; the rest of a longer paste is dropped.
const MAX_INPUT: usize = 64 * 1024;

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

/// How soon the next character of a paste follows the one before it, in
/// terminals that do not mark pastes. Held keys repeat more slowly.
const PASTE_GAP: Duration = Duration::from_millis(10);

/// Styled inline text/secret prompt with masked dots and an optional live
/// compact card above it. Fails with [`Cancelled`] or [`Switched`] when the
/// person leaves it.
///
/// With a URL, the box is there to paste a token or code into, so its letters
/// act as on the waiting screen while it is empty. Terminals mark a paste
/// (bracketed paste); in those that do not, a letter that another one follows
/// within [`PASTE_GAP`] is the start of one. Once the box holds something, or
/// without a URL, letters are text.
pub(crate) fn prompt_input(
    config: &Config,
    name: &str,
    opts: &InputOptions<'_>,
) -> anyhow::Result<String> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        bail!("no terminal to prompt for input");
    }

    let p = Palette::detect();
    let targets = browser::targets(config, name);
    let can_switch_browser = opts.url.is_some() && opts.open_mode.can_open() && targets.len() > 1;
    let mut selected = opts.switch.map_or(0, |(_, screen)| screen.browser.get());
    let mut link_copied = false;

    let mut url_expanded = false;

    let mut shortcut_parts = Vec::new();
    if opts.empty_reads_clipboard {
        shortcut_parts.push(key_hint(p, "Enter (empty)", "paste from clipboard"));
    }
    if opts.url.is_some() && !opts.show_card {
        if opts.open_mode.can_open() {
            shortcut_parts.push(key_hint(p, "o", "open"));
        }
        if can_switch_browser {
            shortcut_parts.push(key_hint(p, "b", "browser"));
        }
        shortcut_parts.push(key_hint(p, "c", "copy link"));
    }
    if let Some((switch, _)) = opts.switch {
        shortcut_parts.push(key_hint(p, "d", switch.hint()));
    }
    let cancel = if opts.url.is_some() {
        "Ctrl+C / q"
    } else {
        "Ctrl+C"
    };
    shortcut_parts.push(key_hint(p, cancel, "cancel"));
    let empty_shortcuts = shortcut_parts.join("   ");
    let filled_shortcuts = [
        key_hint(p, "Enter", "continue"),
        key_hint(p, "Ctrl+U", "clear"),
        key_hint(p, "Ctrl+C", "cancel"),
    ]
    .join("   ");

    let card_rows = if let Some(url) = opts.url.filter(|_| opts.show_card) {
        render_card_lines(
            p,
            &CardState {
                url,
                code: None,
                code_in_url: false,
                target: opts.open_mode.can_open().then(|| &targets[selected]),
                can_switch_browser,
                url_expanded: false,
                link_copied: false,
                code_copied: false,
            },
            terminal_cols(),
        )
        .len()
    } else {
        0
    };

    // Total region managed by redraw:
    //   [card_rows] + (if card_rows > 0: 1 blank) + label row + blank + input row + blank + hints row
    // Cursor rests on the input row (`2` rows above the bottom hints row).
    let header_rows = if card_rows > 0 { card_rows + 3 } else { 2 };
    let total_rows = header_rows + 3; // input + blank + hints

    let mut stderr = std::io::stderr();
    for _ in 0..total_rows {
        writeln!(stderr)?;
    }
    stderr.flush()?;

    let guard = InputTermGuard::enter()?;
    let mut buf: Vec<char> = Vec::new();

    // On the very first draw the cursor is below the allocated block (total_rows
    // down from top); afterwards the cursor sits on the input row (header_rows
    // down from top).
    let mut first_draw = true;

    let redraw = |first_draw: &mut bool,
                  buf: &[char],
                  selected: usize,
                  link_copied: bool,
                  url_expanded: bool,
                  toast: Option<&str>| {
        let up = if *first_draw {
            *first_draw = false;
            total_rows
        } else {
            header_rows
        };
        let cols = terminal_cols();
        let mut err = std::io::stderr();
        let _ = write!(err, "\x1b[{up}A");
        if let Some(url) = opts.url.filter(|_| opts.show_card) {
            let lines = render_card_lines(
                p,
                &CardState {
                    url,
                    code: None,
                    code_in_url: false,
                    target: opts.open_mode.can_open().then(|| &targets[selected]),
                    can_switch_browser,
                    url_expanded,
                    link_copied,
                    code_copied: false,
                },
                cols,
            );
            for line in lines {
                let _ = write!(err, "\r\x1b[2K{line}\n");
            }
            let _ = write!(err, "\r\x1b[2K\n");
        }
        // The row holds `  › `, the input, the cursor and a message, which
        // takes up to half of it; input that does not fit shows its end.
        let room = cols.saturating_sub(5);
        let toast_part = match toast {
            Some(t) => fit(&format!("   {t}"), room / 2),
            None => String::new(),
        };
        let typed: String = if opts.mask {
            "•".repeat(buf.len())
        } else {
            buf.iter().collect()
        };
        let typed = fit_end(&typed, room.saturating_sub(measure_text_width(&toast_part)));
        let cursor_col = 4 + measure_text_width(&typed);
        let shown = if opts.mask {
            format!("{}{typed}{}", p.muted(), p.reset())
        } else {
            typed
        };
        let label = fit(&format!("  {}", opts.label), cols);
        let shortcuts = if buf.is_empty() {
            &empty_shortcuts
        } else {
            &filled_shortcuts
        };
        let shortcuts = fit(&format!("  {shortcuts}"), cols);
        let _ = write!(
            err,
            "\r\x1b[2K{label}\n\r\x1b[2K\n\r\x1b[2K  {}{}›{} {shown}{toast_part}\n\r\x1b[2K\n\r\x1b[2K{shortcuts}\x1b[2A\r\x1b[{cursor_col}C",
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

    redraw(
        &mut first_draw,
        &buf,
        selected,
        link_copied,
        url_expanded,
        None,
    );

    // An event read to see whether a letter starts a paste.
    let mut queued: Option<Event> = None;
    loop {
        if opts
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            finish_lines();
            drop(guard);
            bail!("the sign-in was not completed in time");
        }
        let event = match queued.take() {
            Some(event) => event,
            None => {
                if let Some(deadline) = opts.deadline
                    && !event::poll(deadline.saturating_duration_since(Instant::now()))?
                {
                    finish_lines();
                    drop(guard);
                    bail!("the sign-in was not completed in time");
                }
                event::read()?
            }
        };
        // Whether a letter acts, rather than being text for the box.
        let mut acts = opts.url.is_some() && buf.is_empty();
        if acts
            && matches!(
                event,
                Event::Key(KeyEvent {
                    code: KeyCode::Char(_),
                    modifiers: KeyModifiers::NONE | KeyModifiers::SHIFT,
                    kind: KeyEventKind::Press,
                    ..
                })
            )
            && event::poll(PASTE_GAP)?
        {
            let next = event::read()?;
            acts = !matches!(
                next,
                Event::Key(KeyEvent {
                    code: KeyCode::Char(_),
                    kind: KeyEventKind::Press,
                    ..
                })
            );
            queued = Some(next);
        }
        match event {
            Event::Paste(text) => {
                for ch in text.chars() {
                    if !ch.is_control() && buf.len() < MAX_INPUT {
                        buf.push(ch);
                    }
                }
                redraw(
                    &mut first_draw,
                    &buf,
                    selected,
                    link_copied,
                    url_expanded,
                    None,
                );
            }
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            }) => match (code, modifiers) {
                (KeyCode::Char('c' | 'C' | 'd' | 'D'), m) if m.contains(KeyModifiers::CONTROL) => {
                    finish_lines();
                    drop(guard);
                    return Err(cancelled(SIGN_IN_CANCELLED));
                }
                (KeyCode::Esc, KeyModifiers::NONE) => {
                    finish_lines();
                    drop(guard);
                    return Err(cancelled(SIGN_IN_CANCELLED));
                }
                (KeyCode::Char('q' | 'Q'), KeyModifiers::NONE | KeyModifiers::SHIFT) if acts => {
                    finish_lines();
                    drop(guard);
                    return Err(cancelled(SIGN_IN_CANCELLED));
                }
                (KeyCode::Char('d' | 'D'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if acts && let Some((_, screen)) = opts.switch =>
                {
                    finish_lines();
                    screen.browser.set(selected);
                    // The cursor is on the row under the input.
                    let mut lines = vec![0; header_rows + 1];
                    if url_expanded && let Some(url) = opts.url {
                        lines.extend(url_lines(url));
                    }
                    screen.switch(lines);
                    return Err(Switched.into());
                }
                (KeyCode::Char('v' | 'V'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if acts
                        && opts.show_card
                        && let Some(url) = opts.url =>
                {
                    toggle_url(p, url, &mut url_expanded, header_rows, total_rows);
                    first_draw = true;
                    redraw(
                        &mut first_draw,
                        &buf,
                        selected,
                        link_copied,
                        url_expanded,
                        None,
                    );
                }
                (KeyCode::Enter, _) => {
                    finish_lines();
                    let value: String = buf.into_iter().collect();
                    return Ok(value.trim().to_string());
                }
                (KeyCode::Char('b' | 'B'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if acts && can_switch_browser =>
                {
                    selected = (selected + 1) % targets.len();
                    let toast = if opts.show_card {
                        None
                    } else {
                        Some(format!(
                            "{}↻{} {}Browser: {}{}",
                            p.accent(),
                            p.reset(),
                            p.muted(),
                            targets[selected].label,
                            p.reset()
                        ))
                    };
                    redraw(
                        &mut first_draw,
                        &buf,
                        selected,
                        link_copied,
                        url_expanded,
                        toast.as_deref(),
                    );
                }
                (KeyCode::Char('o' | 'O'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if acts && opts.open_mode.can_open() =>
                {
                    if let Some(url) = opts.url {
                        let target = &targets[selected];
                        let toast = Some(match browser::open_target(config, target, url) {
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
                        });
                        redraw(
                            &mut first_draw,
                            &buf,
                            selected,
                            link_copied,
                            url_expanded,
                            toast.as_deref(),
                        );
                    }
                }
                (KeyCode::Char('c' | 'C'), KeyModifiers::NONE | KeyModifiers::SHIFT) if acts => {
                    if let Some(url) = opts.url {
                        let toast = match clipboard::write(url) {
                            Ok(place) => {
                                link_copied = true;
                                if opts.show_card {
                                    None
                                } else {
                                    Some(format!(
                                        "{}✓{} {}Copied link {place}{}",
                                        p.ok(),
                                        p.reset(),
                                        p.muted(),
                                        p.reset()
                                    ))
                                }
                            }
                            Err(e) => Some(format!(
                                "{}!{} {}Could not copy ({e}){}",
                                p.warn(),
                                p.reset(),
                                p.muted(),
                                p.reset()
                            )),
                        };
                        redraw(
                            &mut first_draw,
                            &buf,
                            selected,
                            link_copied,
                            url_expanded,
                            toast.as_deref(),
                        );
                    }
                }
                (KeyCode::Char('u' | 'U'), m) if m.contains(KeyModifiers::CONTROL) => {
                    buf.clear();
                    redraw(
                        &mut first_draw,
                        &buf,
                        selected,
                        link_copied,
                        url_expanded,
                        None,
                    );
                }
                (KeyCode::Backspace, _) => {
                    if buf.pop().is_some() {
                        redraw(
                            &mut first_draw,
                            &buf,
                            selected,
                            link_copied,
                            url_expanded,
                            None,
                        );
                    }
                }
                (KeyCode::Char(c), m)
                    if !m.contains(KeyModifiers::CONTROL) && !m.contains(KeyModifiers::ALT) =>
                {
                    buf.push(c);
                    redraw(
                        &mut first_draw,
                        &buf,
                        selected,
                        link_copied,
                        url_expanded,
                        None,
                    );
                }
                _ => {}
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_url_keeps_short_clean_urls_and_collapses_oauth_queries() {
        assert_eq!(
            shorten_url("https://github.com/login/device", 40),
            ("https://github.com/login/device".to_string(), false)
        );
        assert_eq!(
            shorten_url(
                "https://oidc.eu-west-1.amazonaws.com/authorize?response_type=code&client_id=abc",
                44
            ),
            ("oidc.eu-west-1.amazonaws.com/authorize…".to_string(), true)
        );
        let (short, truncated) = shorten_url(
            "https://accounts.google.com/o/oauth2/auth?access_type=offline&state=123",
            24,
        );
        assert!(truncated);
        assert_eq!(short.chars().count(), 24);
        assert!(short.ends_with('…'));
    }

    #[test]
    fn card_lines_take_one_row_at_any_width() {
        let target = browser::Target {
            key: Some("work".to_string()),
            label: "Firefox (browser 'a-rather-long-name-for-a-browser')".to_string(),
            custom: true,
        };
        let plain = Palette {
            styled: false,
            truecolor: false,
        };
        let styled = Palette {
            styled: true,
            truecolor: true,
        };
        for cols in 1..=160 {
            for p in [plain, styled] {
                for code in [None, Some("ABCD-1234")] {
                    for target in [None, Some(&target)] {
                        let state = CardState {
                            url: "https://accounts.google.com/o/oauth2/auth?state=123",
                            code,
                            code_in_url: false,
                            target,
                            can_switch_browser: true,
                            url_expanded: false,
                            link_copied: false,
                            code_copied: false,
                        };
                        for line in render_card_lines(p, &state, cols) {
                            let width = measure_text_width(&line);
                            assert!(width <= cols, "{width} of {cols} columns: {line:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn card_shows_every_action_at_80_columns() {
        // A wide label is cut by the columns it takes, not its characters.
        for label in ["Google Chrome (default browser)", &"日本".repeat(25)] {
            card_shows_every_action(label);
        }
    }

    fn card_shows_every_action(label: &str) {
        let target = browser::Target {
            key: None,
            label: label.to_string(),
            custom: false,
        };
        let p = Palette {
            styled: false,
            truecolor: false,
        };
        let state = CardState {
            url: "https://github.com/login/device",
            code: Some("ABCD-1234"),
            code_in_url: false,
            target: Some(&target),
            can_switch_browser: true,
            url_expanded: false,
            link_copied: false,
            code_copied: false,
        };
        let card = render_card_lines(p, &state, 80).join("\n");
        for part in [
            "https://github.com/login/device ",
            "[c] Copy link",
            "[x] Copy code",
            "[b] Switch",
            "[o] Open & copy code\n",
        ] {
            assert!(card.contains(part), "no {part:?} in:\n{card}");
        }
    }

    #[test]
    fn rows_count_wrapped_lines() {
        assert_eq!(rows_of(&[], 80), 0);
        assert_eq!(rows_of(&[0, 80, 81, 200], 80), 1 + 1 + 2 + 3);
    }

    #[test]
    fn kept_sign_in_detail_strips_redundant_prefix() {
        assert_eq!(
            kept_sign_in_detail("signed in as octocat with scopes gist, repo"),
            "octocat with scopes gist, repo"
        );
        assert_eq!(
            kept_sign_in_detail("signed in as alice@example.com"),
            "alice@example.com"
        );
        assert_eq!(
            kept_sign_in_detail("session valid for https://acme.awsapps.com/start"),
            "session valid for https://acme.awsapps.com/start"
        );
        assert_eq!(
            kept_sign_in_detail("browser sign-in active, 2 account(s)"),
            "browser sign-in active, 2 account(s)"
        );
        assert_eq!(kept_sign_in_detail("signed in as "), "");
    }
}
