//! Terminal layout and interactive controls for `fob login`.
//!
//! At an interactive human terminal, sign-ins render a compact card with
//! aligned Link, Code, and Browser rows and inline copy/open/switch actions.
//! While waiting, single letters act: `o` opens in the selected browser, `b`
//! switches between configured `[browsers]` and the system default, `c` copies
//! the link and `x` the code (with inline `✓ Copied` feedback), `v` expands a
//! shortened URL and `d` switches to cross-device sign-in. Screens with an
//! input box take `Ctrl+O`, `Ctrl+B` and `Ctrl+Y` (copy the link, as `Ctrl+C`
//! cancels) instead, since plain letters type into the box; waiting screens
//! take those too.
//! `Ctrl+C`/`Esc` (and `q` while waiting) cancel.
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
use dialoguer::console::{measure_text_width, truncate_str};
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

/// Columns of the terminal, or 88 when it does not say.
fn terminal_cols() -> usize {
    match terminal::size() {
        Ok((cols, _)) if cols > 0 => usize::from(cols),
        _ => 88,
    }
}

fn card_width(cols: usize) -> usize {
    cols.saturating_sub(4).min(108)
}

/// Cuts a styled line to `cols` columns and one row, keeping its escape
/// sequences. Live screens move the cursor up by a fixed number of rows to
/// redraw, so a line that wraps would leave a copy behind on every frame.
fn fit(line: &str, cols: usize) -> String {
    let line = line.replace(['\r', '\n'], " ");
    truncate_str(&line, cols, "…").into_owned()
}

/// The end of `text` that fits in `cols` columns, after a `…` when the start
/// is cut off, so the place where the next character goes stays in view.
fn fit_end(text: &str, cols: usize) -> String {
    if measure_text_width(text) <= cols {
        return text.to_string();
    }
    let mut start = text.len();
    for (i, _) in text.char_indices().rev() {
        if measure_text_width(&text[i..]) + 1 > cols {
            break;
        }
        start = i;
    }
    format!("…{}", &text[start..])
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

/// Truncates `text` to at most `max_chars` characters with a trailing `…`.
fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    let count = text.chars().count();
    if count <= max_chars {
        return (text.to_string(), false);
    }
    if max_chars <= 1 {
        return ("…".to_string(), true);
    }
    let prefix: String = text.chars().take(max_chars - 1).collect();
    (format!("{prefix}…"), true)
}

/// Formats `url` compactly for the card's Link row, hiding long OAuth query
/// strings while keeping short clean URLs (such as `https://github.com/login/device`)
/// intact. Returns `(display_text, was_shortened)`.
pub(crate) fn shorten_url(url: &str, max_chars: usize) -> (String, bool) {
    if !url.contains('?') && url.chars().count() <= max_chars {
        return (url.to_string(), false);
    }
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    if let Some((base, _query)) = stripped.split_once('?') {
        let base = base.trim_end_matches('/');
        if base.chars().count() < max_chars {
            return (format!("{base}…"), true);
        }
        return truncate_chars(base, max_chars);
    }
    let (short, _) = truncate_chars(stripped, max_chars);
    (short, true)
}

fn pad_to(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        String::new()
    } else {
        " ".repeat(width - len)
    }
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
                "\n{logo}\n{}fob{} {}·{} Sign in to {}{}{} {}({}){}{step_suffix}\n\n",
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

/// Live state for rendering the compact Link / Code / Browser card.
struct CardState<'a> {
    url: &'a str,
    code: Option<&'a str>,
    code_in_url: bool,
    target: Option<&'a browser::Target>,
    can_switch_browser: bool,
    /// The screen has an input box, so its keys take `Ctrl` and the URL
    /// cannot be expanded (`Ctrl+V` pastes).
    input: bool,
    url_expanded: bool,
    link_copied: bool,
    code_copied: bool,
}

/// Builds the lines of the compact Link / Code / Browser card, each of which
/// takes a single row on a terminal of `cols` columns.
fn render_card_lines(p: Palette, state: &CardState<'_>, cols: usize) -> Vec<String> {
    let key = |letter: char| {
        if state.input {
            format!("Ctrl+{}", letter.to_ascii_uppercase())
        } else {
            letter.to_string()
        }
    };
    let divider = format!(
        "  {}{}{}",
        p.rule(),
        "─".repeat(card_width(cols)),
        p.reset()
    );

    // `Ctrl+C` cancels, so the link takes another letter under an input box.
    let copy_link = button(p, &key(if state.input { 'y' } else { 'c' }), "Copy link");
    let full_url = if state.input {
        String::new()
    } else {
        format!("  {}", button(p, "v", "Full URL"))
    };
    let open_label = if state.code.is_some() && !state.code_in_url {
        "Open & copy code"
    } else {
        "Open"
    };
    let browser_actions = match state.target {
        Some(_) if state.can_switch_browser => format!(
            "{}  {}",
            button(p, &key('b'), "Switch"),
            primary_button(p, &key('o'), open_label)
        ),
        Some(_) => primary_button(p, &key('o'), open_label),
        None => String::new(),
    };

    // Layout: `  <icon> <label 8>  <value value_col>  <actions>`. The prefix is
    // 14 columns; the value takes what the widest actions leave, whether or
    // not they are shown now, so the columns stay put between redraws.
    let actions = (measure_text_width(&copy_link) + measure_text_width(&full_url))
        .max(measure_text_width(&browser_actions));
    let value_col = cols.saturating_sub(14 + 2 + actions).clamp(12, 44);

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
    let expand_part = if was_shortened && !state.url_expanded {
        full_url
    } else {
        String::new()
    };
    lines.push(format!(
        "  {}↗{} {}Link    {}  {rendered_url}{link_pad}  {link_copy_btn}{expand_part}",
        p.link(),
        p.reset(),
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
            button(p, &key('x'), "Copy code")
        };
        lines.push(format!(
            "  {}◈{} {}Code    {}  {}{}{code}{}{code_pad}  {code_action}",
            p.code(),
            p.reset(),
            p.muted(),
            p.reset(),
            p.bold(),
            p.code(),
            p.reset(),
        ));
    }

    // 3. Browser row (when opening locally is available)
    if let Some(target) = state.target {
        let (browser_text, _) = truncate_chars(&target.label, value_col);
        let browser_pad = pad_to(&browser_text, value_col);
        lines.push(format!(
            "  {}◎{} {}Browser {}  {}{browser_text}{}{browser_pad}  {browser_actions}",
            p.accent(),
            p.reset(),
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

/// Prints a subtle progress/info note (e.g. switched flow).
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
        "  {}↗{} {}Link{}  {}{}{}{}",
        p.link(),
        p.reset(),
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
            "  {}◈{} {}Code{}  {}{}{code}{}{note}",
            p.code(),
            p.reset(),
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
    SwitchToDevice,
    Cancelled,
}

/// Runs a waiting browser/device sign-in (`login_fut`) paired with the
/// interactive compact card and single-key shortcuts.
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

    // Print the static header + intro above the live card.
    eprint!("{}", render_header(&prompt.header));
    eprintln!("  {}", prompt.title);
    for note in &prompt.notes {
        eprintln!("  {}{note}{}", p.muted(), p.reset());
    }
    eprintln!();
    let _ = std::io::stderr().flush();

    // Start the blocking raw-mode live card + spinner + key listener.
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

fn run_waiting_loop(
    config: &Config,
    targets: &[browser::Target],
    prompt: &UrlPrompt,
    mode: OpenMode,
    stop: &AtomicBool,
    action_tx: oneshot::Sender<UiAction>,
) {
    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    const FOOTER_ROWS: usize = 4; // blank + spinner + blank + hints

    let p = Palette::detect();
    let has_separate_code = prompt.code.is_some() && !prompt.code_in_url;
    let can_switch_browser = mode.can_open() && targets.len() > 1;
    let mut selected: usize = 0;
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
            input: false,
            url_expanded,
            link_copied: false,
            code_copied: false,
        },
        terminal_cols(),
    );
    let card_rows = initial_card.len();
    let total_rows = card_rows + FOOTER_ROWS;

    let Ok(mut _guard) = WaitingTermGuard::enter(total_rows, FOOTER_ROWS) else {
        return;
    };

    let mut frame: usize = 0;

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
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
                input: false,
                url_expanded,
                link_copied: link_copied_until.is_some(),
                code_copied: code_copied_until.is_some(),
            },
            cols,
        );

        let mut hints = Vec::new();
        if prompt.can_switch_device {
            hints.push(key_hint(p, "d", "other device"));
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
                    return;
                }
                (
                    KeyCode::Esc | KeyCode::Char('q' | 'Q'),
                    KeyModifiers::NONE | KeyModifiers::SHIFT,
                ) => {
                    let _ = action_tx.send(UiAction::Cancelled);
                    return;
                }
                // `o` and `b` also take `Ctrl`, as on screens with an input box.
                (KeyCode::Char('b' | 'B'), m)
                    if !m.contains(KeyModifiers::ALT) && can_switch_browser =>
                {
                    selected = (selected + 1) % targets.len();
                    toast = None;
                    toast_until = None;
                }
                (KeyCode::Enter, KeyModifiers::NONE) | (KeyCode::Char('o' | 'O'), _)
                    if !modifiers.contains(KeyModifiers::ALT) && mode.can_open() =>
                {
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
                // `Ctrl+Y` as on screens with an input box.
                (KeyCode::Char('c' | 'C'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                | (KeyCode::Char('y' | 'Y'), KeyModifiers::CONTROL) => {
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
                (KeyCode::Char('v' | 'V'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if !url_expanded =>
                {
                    // Clear the live block, print the full URL cleanly in scrollback
                    // so the user can inspect/select it, then re-allocate the live block below.
                    let mut err = std::io::stderr();
                    let _ = write!(err, "\x1b[{total_rows}A");
                    for _ in 0..total_rows {
                        let _ = write!(err, "\r\x1b[2K\n");
                    }
                    let _ = write!(
                        err,
                        "\x1b[{total_rows}A\r  {}{}{}{}\r\n\r\n",
                        p.link(),
                        p.underline(),
                        prompt.url,
                        p.reset(),
                    );
                    for _ in 0..total_rows {
                        let _ = write!(err, "\r\n");
                    }
                    let _ = err.flush();
                    url_expanded = true;
                }
                (KeyCode::Char('d' | 'D'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                    if prompt.can_switch_device =>
                {
                    let _ = action_tx.send(UiAction::SwitchToDevice);
                    return;
                }
                _ => {}
            }
        }
        frame = frame.wrapping_add(1);
    }
}

/// Renders the header + instructions for a paste-code / paste-token sign-in
/// screen. The interactive compact card itself is drawn inside [`prompt_input`] so
/// `Ctrl+B` (switch browser), `Ctrl+Y` (copy link), and `Ctrl+O` (open) update
/// the card in place right above the input line.
pub(crate) fn show_paste_screen(config: &Config, name: &str, prompt: &UrlPrompt, mode: OpenMode) {
    if !interactive() {
        print_plain_prompt(config, name, prompt, mode);
        return;
    }

    let p = Palette::detect();
    eprint!("{}", render_header(&prompt.header));
    eprintln!("  {}", prompt.title);
    for note in &prompt.notes {
        eprintln!("  {}{note}{}", p.muted(), p.reset());
    }
    eprintln!();
    let _ = std::io::stderr().flush();
}

/// Options for [`prompt_input`].
pub(crate) struct InputOptions<'a> {
    pub(crate) label: &'a str,
    pub(crate) mask: bool,
    pub(crate) url: Option<&'a str>,
    pub(crate) show_card: bool,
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

/// Styled inline text/secret prompt with an optional live compact card above it
/// supporting `Ctrl+O` (open in selected browser), `Ctrl+B` (switch browser in
/// place), `Ctrl+Y` (copy link with inline `✓ Copied`), bracketed paste, and
/// masked dots.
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
    let mut link_copied = false;

    let mut shortcut_parts = Vec::new();
    if opts.empty_reads_clipboard {
        shortcut_parts.push(key_hint(p, "Enter (empty)", "paste from clipboard"));
    }
    if opts.url.is_some() && !opts.show_card {
        if opts.open_mode.can_open() {
            shortcut_parts.push(key_hint(p, "Ctrl+O", "open"));
        }
        if can_switch_browser {
            shortcut_parts.push(key_hint(p, "Ctrl+B", "browser"));
        }
        shortcut_parts.push(key_hint(p, "Ctrl+Y", "copy link"));
    }
    shortcut_parts.push(key_hint(p, "Ctrl+C", "cancel"));
    let shortcuts = shortcut_parts.join("   ");

    let card_rows = if let Some(url) = opts.url.filter(|_| opts.show_card) {
        render_card_lines(
            p,
            &CardState {
                url,
                code: None,
                code_in_url: false,
                target: opts.open_mode.can_open().then(|| &targets[selected]),
                can_switch_browser,
                input: true,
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

    let _guard = InputTermGuard::enter()?;
    let mut buf: Vec<char> = Vec::new();

    // On the very first draw the cursor is below the allocated block (total_rows
    // down from top); afterwards the cursor sits on the input row (header_rows
    // down from top).
    let mut first_draw = true;

    let redraw = |first_draw: &mut bool,
                  buf: &[char],
                  selected: usize,
                  link_copied: bool,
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
                    input: true,
                    url_expanded: false,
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

    redraw(&mut first_draw, &buf, selected, link_copied, None);

    loop {
        match event::read()? {
            Event::Paste(text) => {
                for ch in text.chars() {
                    if !ch.is_control() {
                        buf.push(ch);
                    }
                }
                redraw(&mut first_draw, &buf, selected, link_copied, None);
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
                        toast.as_deref(),
                    );
                }
                (KeyCode::Char('o' | 'O'), m)
                    if m.contains(KeyModifiers::CONTROL) && opts.open_mode.can_open() =>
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
                            toast.as_deref(),
                        );
                    }
                }
                (KeyCode::Char('y' | 'Y'), m) if m.contains(KeyModifiers::CONTROL) => {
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
                            toast.as_deref(),
                        );
                    }
                }
                (KeyCode::Char('u' | 'U'), m) if m.contains(KeyModifiers::CONTROL) => {
                    buf.clear();
                    redraw(&mut first_draw, &buf, selected, link_copied, None);
                }
                (KeyCode::Backspace, _) => {
                    if buf.pop().is_some() {
                        redraw(&mut first_draw, &buf, selected, link_copied, None);
                    }
                }
                (KeyCode::Char(c), m)
                    if !m.contains(KeyModifiers::CONTROL) && !m.contains(KeyModifiers::ALT) =>
                {
                    buf.push(c);
                    redraw(&mut first_draw, &buf, selected, link_copied, None);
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
                for (input, code) in [(false, None), (false, Some("ABCD-1234")), (true, None)] {
                    for target in [None, Some(&target)] {
                        let state = CardState {
                            url: "https://accounts.google.com/o/oauth2/auth?state=123",
                            code,
                            code_in_url: false,
                            target,
                            can_switch_browser: true,
                            input,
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
        let target = browser::Target {
            key: None,
            label: "Google Chrome (default browser)".to_string(),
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
            input: false,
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

        // `Ctrl+C` cancels under an input box, so the link's key differs.
        let state = CardState {
            code: None,
            input: true,
            ..state
        };
        let card = render_card_lines(p, &state, 80).join("\n");
        assert!(card.contains("[Ctrl+Y] Copy link"), "{card}");
    }

    #[test]
    fn fit_keeps_one_row_and_closes_styles() {
        assert_eq!(fit("short", 10), "short");
        assert_eq!(fit("two\nlines", 20), "two lines");
        assert_eq!(fit("\x1b[1mabcdef\x1b[0m", 4), "\x1b[1mabc…\x1b[0m");
    }

    #[test]
    fn fit_end_keeps_the_end_of_long_input() {
        assert_eq!(fit_end("abc", 3), "abc");
        assert_eq!(fit_end("abcdef", 4), "…def");
        assert_eq!(fit_end("日本語", 4), "…語");
    }
}
