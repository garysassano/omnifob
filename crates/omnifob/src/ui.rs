//! What the interactive screens share: colours, line fitting, key hints, the
//! title line and the end of a cancelled screen.

use crossterm::terminal;
use dialoguer::console::{measure_text_width, truncate_str};

use crate::picker::{Tint, Tone};
use crate::{interactive, logging};

/// Palette abstraction supporting truecolor terminals, 16-color terminals, and `NO_COLOR`.
#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub(crate) styled: bool,
    pub(crate) truecolor: bool,
}

impl Palette {
    pub(crate) fn detect() -> Self {
        let styled = logging::colors_on_stderr();
        let truecolor = styled && supports_truecolor();
        Self { styled, truecolor }
    }

    pub(crate) fn detect_stdout() -> Self {
        let styled = logging::colors_on_stdout();
        let truecolor = styled && supports_truecolor();
        Self { styled, truecolor }
    }

    pub(crate) fn reset(self) -> &'static str {
        if self.styled { "\x1b[0m" } else { "" }
    }

    pub(crate) fn bold(self) -> &'static str {
        if self.styled { "\x1b[1m" } else { "" }
    }

    pub(crate) fn underline(self) -> &'static str {
        if self.styled { "\x1b[4m" } else { "" }
    }

    pub(crate) fn link(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;96;165;250m"
        } else {
            "\x1b[94m"
        }
    }

    pub(crate) fn link_bright(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;125;211;252m"
        } else {
            "\x1b[96m"
        }
    }

    pub(crate) fn rule(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;90;98;112m"
        } else {
            "\x1b[2m"
        }
    }

    pub(crate) fn muted(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;148;163;184m"
        } else {
            "\x1b[2m"
        }
    }

    pub(crate) fn code(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;251;191;36m"
        } else {
            "\x1b[93m"
        }
    }

    pub(crate) fn ok(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;74;222;128m"
        } else {
            "\x1b[92m"
        }
    }

    pub(crate) fn warn(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;251;146;60m"
        } else {
            "\x1b[91m"
        }
    }

    pub(crate) fn danger(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;248;113;113m"
        } else {
            "\x1b[91m"
        }
    }

    pub(crate) fn tint(self, rgb: Option<Tint>) -> String {
        match rgb {
            Some((r, g, b)) if self.truecolor => format!("\x1b[38;2;{r};{g};{b}m"),
            _ => self.muted().to_string(),
        }
    }

    pub(crate) fn dot(self, tone: Tone) -> (&'static str, &'static str) {
        match tone {
            Tone::Good => ("●", self.ok()),
            Tone::Warn => ("!", self.code()),
            Tone::Off => ("○", self.muted()),
        }
    }

    pub(crate) fn accent(self) -> &'static str {
        if !self.styled {
            ""
        } else if self.truecolor {
            "\x1b[38;2;56;189;248m"
        } else {
            "\x1b[96m"
        }
    }

    pub(crate) fn key(self) -> &'static str {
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
pub(crate) fn terminal_cols() -> usize {
    match terminal::size() {
        Ok((cols, _)) if cols > 0 => usize::from(cols),
        _ => 88,
    }
}

pub(crate) fn card_width(cols: usize) -> usize {
    cols.saturating_sub(4).min(108)
}

/// Columns `text` takes in a terminal: wide characters count two, combining
/// marks and escape sequences none.
pub(crate) fn width(text: &str) -> usize {
    measure_text_width(text)
}

/// `text` followed by the spaces that make it `cols` columns wide, by
/// [`width`]; unchanged when it is that wide already. `format!("{text:cols$}")`
/// counts characters, which puts the next column off after a wide one.
pub(crate) fn pad(text: &str, cols: usize) -> String {
    format!("{text}{}", " ".repeat(cols.saturating_sub(width(text))))
}

/// Cuts a styled line to `cols` columns and one row, keeping its escape
/// sequences. Live screens move the cursor up by a fixed number of rows to
/// redraw, so a line that wraps would leave a copy behind on every frame.
pub(crate) fn fit(line: &str, cols: usize) -> String {
    let line = line.replace(['\r', '\n'], " ");
    truncate_str(&line, cols, "…").into_owned()
}

/// The end of `text` that fits in `cols` columns, after a `…` when the start
/// is cut off, so the place where the next character goes stays in view.
pub(crate) fn fit_end(text: &str, cols: usize) -> String {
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

pub(crate) fn key_hint(p: Palette, key: &str, label: &str) -> String {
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

/// The first line of a screen: `◆ fob · <title>`, with `title` in bold.
pub(crate) fn title_line(p: Palette, title: &str) -> String {
    format!(
        "{}{}◆ fob{} {}·{} {}{title}{}",
        p.bold(),
        p.accent(),
        p.reset(),
        p.muted(),
        p.reset(),
        p.bold(),
        p.reset(),
    )
}

/// Prints what was picked or answered, so it stays above what follows.
pub(crate) fn print_answer(question: &str, answer: &str) {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✓{} {}{question}{} {answer}",
            p.ok(),
            p.reset(),
            p.muted(),
            p.reset(),
        );
    }
}

/// Marker error returned when the user explicitly cancels an interactive
/// screen (`Ctrl+C`, `Esc`, or `q`). `main` recognises it so the clean styled
/// cancellation line is not followed by a duplicate `fob: cancelled`.
#[derive(Debug)]
pub(crate) struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// Prints `message` as the cancellation line at an interactive terminal and returns
/// the [`Cancelled`] marker error.
pub(crate) fn cancelled(message: &str) -> anyhow::Error {
    if interactive() {
        let p = Palette::detect();
        eprintln!(
            "{}✗{} {}{message}{}\n",
            p.warn(),
            p.reset(),
            p.muted(),
            p.reset()
        );
    }
    Cancelled.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_counts_columns_not_characters() {
        // Wide (two columns each), combining (none) and styled text.
        assert_eq!(width("日本"), 4);
        assert_eq!(width("e\u{301}"), 1);
        assert_eq!(width("\x1b[1mab\x1b[0m"), 2);
        assert_eq!(pad("日本", 6), "日本  ");
        assert_eq!(pad("e\u{301}", 3), "e\u{301}  ");
        assert_eq!(pad("\x1b[1mab\x1b[0m", 3), "\x1b[1mab\x1b[0m ");
        assert_eq!(pad("longer", 3), "longer");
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
