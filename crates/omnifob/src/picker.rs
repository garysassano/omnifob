//! The list every `fob` question with fixed answers shows: which integration
//! to sign in to, which profile to use, how an account signs in.
//!
//! It looks like the `fob login` card and is erased once something is picked,
//! so what follows takes its place. Typing filters it, so letters are text
//! here; `Tab` changes the order, and `Esc` and `Ctrl+C` leave it.

use std::io::{IsTerminal, Write};

use anyhow::bail;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use dialoguer::console::measure_text_width;

use crate::ui::{Palette, card_width, fit, fit_end, key_hint, terminal_cols, title_line};

/// An RGB colour that tells a kind of choice apart, on truecolor terminals.
pub(crate) type Tint = (u8, u8, u8);

/// How a choice's state reads at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Good,
    Warn,
    Off,
}

/// A choice's state marker and optional trailing text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChoiceState {
    tone: Tone,
    text: String,
    compact: Option<String>,
}

/// One row of a [`Picker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Choice {
    name: String,
    detail: String,
    keywords: String,
    help: String,
    tint: Option<Tint>,
    state: Option<ChoiceState>,
}

impl Choice {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            detail: String::new(),
            keywords: String::new(),
            help: String::new(),
            tint: None,
            state: None,
        }
    }

    /// A second column, which typing filters by too.
    pub(crate) fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    /// Extra search terms that match when typing without cluttering the row.
    pub(crate) fn keywords(mut self, keywords: impl Into<String>) -> Self {
        self.keywords = keywords.into();
        self
    }

    /// What picking it means, shown under the list while the cursor is on it.
    pub(crate) fn help(mut self, help: impl Into<String>) -> Self {
        self.help = help.into();
        self
    }

    /// The colour of the second column.
    pub(crate) fn tint(mut self, tint: Option<Tint>) -> Self {
        self.tint = tint;
        self
    }

    /// A left-side state marker with optional full text on the right.
    pub(crate) fn state(mut self, tone: Tone, text: impl Into<String>) -> Self {
        self.state = Some(ChoiceState {
            tone,
            text: text.into(),
            compact: None,
        });
        self
    }

    /// Shorter trailing state text used when the full text does not fit the
    /// terminal width (an empty string shows only the left marker).
    pub(crate) fn state_compact(mut self, compact: impl Into<String>) -> Self {
        if let Some(state) = &mut self.state {
            state.compact = Some(compact.into());
        }
        self
    }
}

/// An order the list can be in.
pub(crate) struct Sort {
    /// What it sorts by, as in "Sorted by name".
    by: &'static str,
    /// Indices of every choice, the first on top.
    order: Vec<usize>,
}

impl Sort {
    /// The `items` by `key`; equal ones keep their order.
    pub(crate) fn by_key<T, K: Ord>(by: &'static str, items: &[T], key: impl Fn(&T) -> K) -> Self {
        let mut order: Vec<usize> = (0..items.len()).collect();
        order.sort_by_key(|&i| key(&items[i]));
        Self { by, order }
    }
}

/// A list to pick one [`Choice`] from.
pub(crate) struct Picker<'a> {
    /// What the screen is for, in its title line.
    pub(crate) title: &'a str,
    /// The question or instruction above the list.
    pub(crate) prompt: &'a str,
    /// What `Enter` does, for the key hints.
    pub(crate) enter: &'a str,
    /// Typing filters the list.
    pub(crate) search: bool,
    /// Index of the choice the list starts on; the top one without it.
    pub(crate) start: Option<usize>,
    /// The orders `Tab` goes through, the first one to start with. Without
    /// any, the choices stay as given.
    pub(crate) sorts: Vec<Sort>,
}

/// Where a picker is: what was typed, and what that leaves.
struct State {
    query: String,
    /// Position of the current order in [`Picker::sorts`].
    sort: usize,
    /// `Tab` was pressed, so matches keep the order it chose. Until then the
    /// best match comes first.
    sorted: bool,
    /// Indices of the matching choices, the best first.
    found: Vec<usize>,
    /// Position in `found`.
    cursor: usize,
    /// First position in `found` that is shown.
    top: usize,
}

impl State {
    fn new(choices: &[Choice], sorts: &[Sort], start: Option<usize>) -> Self {
        let mut state = Self {
            query: String::new(),
            sort: 0,
            sorted: false,
            found: Vec::new(),
            cursor: 0,
            top: 0,
        };
        state.filter(choices, sorts);
        state.cursor = start
            .and_then(|start| state.found.iter().position(|&i| i == start))
            .unwrap_or(0);
        state
    }

    /// Lists what matches the query, from the top.
    fn filter(&mut self, choices: &[Choice], sorts: &[Sort]) {
        let order = match sorts.get(self.sort) {
            Some(sort) => sort.order.clone(),
            None => (0..choices.len()).collect(),
        };
        let mut ranked: Vec<(u8, usize)> = order
            .into_iter()
            .filter_map(|i| Some((matches(&choices[i], &self.query)?.0, i)))
            .collect();
        if !self.sorted {
            // Stable, so equal matches keep the list's order.
            ranked.sort_by_key(|(rank, _)| *rank);
        }
        self.found = ranked.into_iter().map(|(_, i)| i).collect();
        self.cursor = 0;
        self.top = 0;
    }

    /// Moves by `by` rows, around the ends when `wrap`.
    fn step(&mut self, by: isize, wrap: bool) {
        let Some(last) = self.found.len().checked_sub(1) else {
            return;
        };
        self.cursor = match self.cursor.checked_add_signed(by) {
            Some(to) if to <= last => to,
            Some(_) if wrap => 0,
            Some(_) => last,
            None if wrap => last,
            None => 0,
        };
    }

    /// Keeps the cursor within the `page` rows that are shown.
    fn scroll(&mut self, page: usize) {
        self.top = self
            .top
            .min(self.cursor)
            .max((self.cursor + 1).saturating_sub(page))
            .min(self.found.len().saturating_sub(page));
    }
}

/// How well `choice` matches `query`, the lowest first, and the positions of
/// the matched characters in its name followed by its detail. The rules are
/// those of `fob exec <words>`: every word has to appear, ignoring case, and
/// the worst-matching one counts, where a whole word (0) beats the start of
/// one (1), which beats text anywhere (2). Capitals start words too, as in
/// `ReadOnly`.
fn matches(choice: &Choice, query: &str) -> Option<(u8, Vec<usize>)> {
    let text: Vec<char> = if choice.keywords.is_empty() {
        format!("{} {}", choice.name, choice.detail)
    } else {
        format!("{} {} {}", choice.name, choice.detail, choice.keywords)
    }
    .chars()
    .collect();
    let lower = |c: char| c.to_lowercase().next().unwrap_or(c);
    let boundary = |at: usize| {
        at == 0
            || at == text.len()
            || !text[at].is_alphanumeric()
            || !text[at - 1].is_alphanumeric()
            || (text[at].is_uppercase() && text[at - 1].is_lowercase())
    };
    let mut worst = 0;
    let mut marked = Vec::new();
    for word in query.split(|c: char| c.is_whitespace() || c == '/') {
        let word: Vec<char> = word.chars().map(lower).collect();
        if word.is_empty() {
            continue;
        }
        let (rank, at) = text
            .windows(word.len())
            .enumerate()
            .filter(|(_, found)| found.iter().zip(&word).all(|(a, b)| lower(*a) == *b))
            .map(|(at, _)| match (boundary(at), boundary(at + word.len())) {
                (true, true) => (0, at),
                (true, false) => (1, at),
                _ => (2, at),
            })
            .min()?;
        worst = worst.max(rank);
        marked.extend(at..at + word.len());
    }
    Some((worst, marked))
}

/// `text` in `style`, with the characters at `marked` picked out.
fn highlight(p: Palette, text: &str, style: &str, marked: impl Fn(usize) -> bool) -> String {
    let mut out = String::from(style);
    for (i, c) in text.chars().enumerate() {
        if marked(i) {
            out.push_str(&format!(
                "{}{}{}{c}{}{style}",
                p.reset(),
                p.bold(),
                p.link_bright(),
                p.reset()
            ));
        } else {
            out.push(c);
        }
    }
    out.push_str(p.reset());
    out
}

/// Rows around the list: blank, title, blank, prompt, blank, two dividers,
/// blank and key hints, then the search line and its blank, and the line that
/// explains the choice under the cursor.
fn chrome(search: bool, help: bool) -> usize {
    9 + if search { 2 } else { 0 } + usize::from(help)
}

fn has_help(choices: &[Choice]) -> bool {
    choices.iter().any(|c| !c.help.is_empty())
}

impl Picker<'_> {
    /// Shows the list and returns the index of what was picked, or `None` when
    /// the person left it.
    pub(crate) fn pick(&self, choices: &[Choice]) -> anyhow::Result<Option<usize>> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            bail!("no terminal to ask in");
        }
        if choices.is_empty() {
            return Ok(None);
        }
        let p = Palette::detect();
        let mut state = State::new(choices, &self.sorts, self.start);
        let mut screen = Drawn::enter(self.search)?;
        loop {
            let rows = terminal::size().map_or(24, |(_, rows)| usize::from(rows));
            let page = rows
                .saturating_sub(chrome(self.search, has_help(choices)))
                .clamp(1, choices.len());
            state.scroll(page);
            screen.draw(&self.lines(p, choices, &state, page, terminal_cols()), &{
                let typed = fit_end(&state.query, terminal_cols().saturating_sub(5));
                4 + measure_text_width(&typed)
            });

            let (code, modifiers) = match event::read()? {
                Event::Key(KeyEvent {
                    code,
                    modifiers,
                    kind: KeyEventKind::Press | KeyEventKind::Repeat,
                    ..
                }) => (code, modifiers),
                _ => continue,
            };
            let control = modifiers.contains(KeyModifiers::CONTROL);
            match code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c' | 'C' | 'd' | 'D') if control => return Ok(None),
                KeyCode::Enter => {
                    if let Some(&picked) = state.found.get(state.cursor) {
                        return Ok(Some(picked));
                    }
                }
                KeyCode::Up => state.step(-1, true),
                KeyCode::Down => state.step(1, true),
                KeyCode::Char('p' | 'P') if control => state.step(-1, true),
                KeyCode::Char('n' | 'N') if control => state.step(1, true),
                KeyCode::PageUp => state.step(-page.cast_signed(), false),
                KeyCode::PageDown => state.step(page.cast_signed(), false),
                KeyCode::Home => state.cursor = 0,
                KeyCode::End => state.cursor = state.found.len().saturating_sub(1),
                KeyCode::Tab | KeyCode::BackTab if self.sorts.len() > 1 => {
                    let by = if code == KeyCode::Tab {
                        1
                    } else {
                        self.sorts.len() - 1
                    };
                    state.sort = (state.sort + by) % self.sorts.len();
                    state.sorted = true;
                    state.filter(choices, &self.sorts);
                }
                KeyCode::Char('u' | 'U') if control && self.search => {
                    state.query.clear();
                    state.filter(choices, &self.sorts);
                }
                KeyCode::Backspace if self.search => {
                    if state.query.pop().is_some() {
                        state.filter(choices, &self.sorts);
                    }
                }
                KeyCode::Char(c)
                    if self.search && !control && !modifiers.contains(KeyModifiers::ALT) =>
                {
                    state.query.push(c);
                    state.filter(choices, &self.sorts);
                }
                _ => {}
            }
        }
    }

    /// The screen's lines, each of one row. As many for every query, so it
    /// does not jump while typing.
    fn lines(
        &self,
        p: Palette,
        choices: &[Choice],
        state: &State,
        page: usize,
        cols: usize,
    ) -> Vec<String> {
        #[derive(Clone, Copy)]
        enum StateMode {
            Full,
            Compact,
            MarkerOnly,
        }

        let has_marker = choices.iter().any(|c| c.state.is_some());
        let visible: Vec<&Choice> = if state.found.is_empty() {
            choices.iter().collect()
        } else {
            state.found.iter().map(|&i| &choices[i]).collect()
        };
        let width = |text: fn(&Choice) -> &str| {
            visible
                .iter()
                .map(|c| measure_text_width(text(c)))
                .max()
                .unwrap_or(0)
        };
        let name_width = width(|c| &c.name);
        let detail_width = width(|c| &c.detail);
        let full_state_width = visible
            .iter()
            .filter_map(|c| c.state.as_ref())
            .map(|s| measure_text_width(&s.text))
            .max()
            .unwrap_or(0);
        let compact_state_width = visible
            .iter()
            .filter_map(|c| c.state.as_ref())
            .map(|s| measure_text_width(s.compact.as_deref().unwrap_or(&s.text)))
            .max()
            .unwrap_or(0);
        let has_compact_variant = visible
            .iter()
            .filter_map(|c| c.state.as_ref())
            .any(|s| s.compact.is_some());

        let prefix_width = 4 + if has_marker { 2 } else { 0 };
        let row_width = |gap: usize, st_width: usize| {
            let detail_col = if detail_width > 0 {
                gap + detail_width
            } else {
                0
            };
            let state_col = if st_width > 0 { gap + st_width } else { 0 };
            prefix_width + name_width + detail_col + state_col
        };

        let (gap_width, state_mode) = if full_state_width == 0 {
            let gap = if row_width(3, 0) <= cols { 3 } else { 2 };
            (gap, StateMode::MarkerOnly)
        } else if row_width(3, full_state_width) <= cols {
            (3, StateMode::Full)
        } else if row_width(2, full_state_width) <= cols {
            (2, StateMode::Full)
        } else if has_compact_variant && row_width(3, compact_state_width) <= cols {
            (3, StateMode::Compact)
        } else if has_compact_variant && row_width(2, compact_state_width) <= cols {
            (2, StateMode::Compact)
        } else {
            let gap = if row_width(3, 0) <= cols { 3 } else { 2 };
            (gap, StateMode::MarkerOnly)
        };
        let col_gap = " ".repeat(gap_width);
        let pad = |text: &str, to: usize| " ".repeat(to.saturating_sub(measure_text_width(text)));
        let divider = format!(
            "  {}{}{}",
            p.rule(),
            "─".repeat(card_width(cols)),
            p.reset()
        );

        let mut lines = vec![
            String::new(),
            title_line(p, self.title),
            String::new(),
            match self.sorts.get(state.sort) {
                Some(sort) => format!(
                    "  {}   {}Sorted by {}.{}",
                    self.prompt,
                    p.muted(),
                    sort.by,
                    p.reset()
                ),
                None => format!("  {}", self.prompt),
            },
            String::new(),
            divider.clone(),
        ];
        for row in 0..page {
            let at = state.top + row;
            let Some(&index) = state.found.get(at) else {
                lines.push(if row == 0 {
                    format!("    {}Nothing matches.{}", p.muted(), p.reset())
                } else {
                    String::new()
                });
                continue;
            };
            let choice = &choices[index];
            let marks = matches(choice, &state.query).map_or(Vec::new(), |(_, at)| at);
            let selected = at == state.cursor;
            let (arrow, name_style) = if selected {
                (
                    format!("{}{}›{}", p.bold(), p.accent(), p.reset()),
                    p.bold(),
                )
            } else {
                (" ".to_string(), "")
            };
            let marker = if has_marker {
                match &choice.state {
                    Some(st) => {
                        let (dot, colour) = p.dot(st.tone);
                        format!("{colour}{dot}{} ", p.reset())
                    }
                    None => "  ".to_string(),
                }
            } else {
                String::new()
            };
            let mut line = format!(
                "  {arrow} {marker}{}",
                highlight(p, &choice.name, name_style, |i| marks.contains(&i))
            );
            let trailing_state = choice.state.as_ref().and_then(|st| {
                let text = match state_mode {
                    StateMode::Full => st.text.as_str(),
                    StateMode::Compact => st.compact.as_deref().unwrap_or(st.text.as_str()),
                    StateMode::MarkerOnly => "",
                };
                (!text.is_empty()).then_some((st.tone, text))
            });
            if detail_width > 0 && (!choice.detail.is_empty() || trailing_state.is_some()) {
                let offset = choice.name.chars().count() + 1;
                let tint = p.tint(choice.tint);
                line.push_str(&format!(
                    "{}{col_gap}{}",
                    pad(&choice.name, name_width),
                    highlight(p, &choice.detail, &tint, |i| marks.contains(&(i + offset)))
                ));
            }
            if let Some((tone, text)) = trailing_state {
                let (_, colour) = p.dot(tone);
                let gap = if detail_width > 0 {
                    pad(&choice.detail, detail_width)
                } else {
                    pad(&choice.name, name_width)
                };
                line.push_str(&format!("{gap}{col_gap}{colour}{text}{}", p.reset()));
            }
            lines.push(line);
        }
        lines.push(divider);
        if has_help(choices) {
            let help = state.found.get(state.cursor).map(|&i| &*choices[i].help);
            lines.push(format!("  {}", help.unwrap_or_default()));
        }
        lines.push(String::new());

        let mut hints = vec![key_hint(p, "↑↓", "move"), key_hint(p, "Enter", self.enter)];
        if self.search {
            let typed = if state.query.is_empty() {
                format!("{}type to search{}", p.muted(), p.reset())
            } else {
                fit_end(&state.query, cols.saturating_sub(5))
            };
            let count = if state.query.is_empty() && state.found.len() <= page {
                String::new()
            } else {
                format!(
                    "   {}{} of {}{}",
                    p.muted(),
                    state.found.len(),
                    choices.len(),
                    p.reset()
                )
            };
            lines.push(format!(
                "  {}{}›{} {typed}{count}",
                p.bold(),
                p.accent(),
                p.reset()
            ));
            lines.push(String::new());
        }
        if self.sorts.len() > 1 {
            hints.push(key_hint(p, "Tab", "sort"));
        }
        hints.push(key_hint(p, "Esc", "cancel"));
        lines.push(format!("  {}", hints.join("   ")));
        lines.iter().map(|line| fit(line, cols)).collect()
    }
}

/// The screen on the terminal, in raw mode until dropped, which erases it.
struct Drawn {
    search: bool,
    /// Rows from the screen's top to the cursor.
    above: usize,
}

impl Drawn {
    fn enter(search: bool) -> std::io::Result<Self> {
        enable_raw_mode()?;
        Ok(Self { search, above: 0 })
    }

    /// Draws `lines` over the previous ones and puts the cursor in the search
    /// line, at column `column`, or hides it when there is none.
    fn draw(&mut self, lines: &[String], column: &usize) {
        let mut out = self.to_top();
        out.push_str("\x1b[?25l");
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            out.push_str(&format!("\x1b[2K{line}"));
        }
        out.push_str("\x1b[J");
        self.above = lines.len() - 1;
        if self.search {
            out.push_str(&format!("\x1b[2A\r\x1b[{column}C\x1b[?25h"));
            self.above -= 2;
        }
        let mut err = std::io::stderr();
        let _ = write!(err, "{out}");
        let _ = err.flush();
    }

    fn to_top(&self) -> String {
        match self.above {
            0 => "\r".to_string(),
            rows => format!("\x1b[{rows}A\r"),
        }
    }
}

impl Drop for Drawn {
    fn drop(&mut self) {
        let mut err = std::io::stderr();
        let _ = write!(err, "{}\x1b[J\x1b[?25h", self.to_top());
        let _ = err.flush();
        let _ = disable_raw_mode();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Palette = Palette {
        styled: false,
        truecolor: false,
    };

    fn choices() -> Vec<Choice> {
        vec![
            Choice::new("gh-work")
                .detail("GitHub · octocat")
                .state(Tone::Good, "signed in")
                .state_compact(""),
            Choice::new("acme")
                .detail("AWS IAM Identity Center")
                .state(Tone::Warn, "sign-in may have ended")
                .state_compact("check"),
            Choice::new("cf")
                .detail("Cloudflare")
                .state(Tone::Off, "signed out")
                .state_compact(""),
        ]
    }

    fn picker(search: bool) -> Picker<'static> {
        Picker {
            title: "Sign in",
            prompt: "Pick an integration.",
            enter: "sign in",
            search,
            start: None,
            sorts: Vec::new(),
        }
    }

    #[test]
    fn rows_align_their_columns() {
        let choices = choices();
        let state = State::new(&choices, &[], Some(1));
        let lines = picker(true).lines(PLAIN, &choices, &state, 3, 80);
        assert_eq!(lines[1], "◆ fob · Sign in");
        assert_eq!(
            lines[6..9],
            [
                "    ● gh-work   GitHub · octocat          signed in",
                "  › ! acme      AWS IAM Identity Center   sign-in may have ended",
                "    ○ cf        Cloudflare                signed out",
            ]
        );
    }

    #[test]
    fn a_narrow_list_keeps_the_left_marker_and_uses_compact_warning_text() {
        let choices = choices();
        // At 50 cols full state text does not fit, so warnings compact to `check` while
        // healthy and signed-out rows keep their left marker without trailing text.
        let lines = picker(true).lines(PLAIN, &choices, &State::new(&choices, &[], None), 3, 50);
        assert_eq!(
            lines[6..9],
            [
                "  › ● gh-work   GitHub · octocat",
                "    ! acme      AWS IAM Identity Center   check",
                "    ○ cf        Cloudflare",
            ]
        );
        // Even at 40 cols the left marker stays visible and never gets clipped.
        let narrow = picker(true).lines(PLAIN, &choices, &State::new(&choices, &[], None), 3, 40);
        assert!(narrow[6].starts_with("  › ● gh-work"), "{:?}", narrow[6]);
        assert!(narrow[7].starts_with("    ! acme"), "{:?}", narrow[7]);
        assert!(narrow[8].starts_with("    ○ cf"), "{:?}", narrow[8]);
    }

    #[test]
    fn mixed_and_stateless_pickers_handle_marker_column_cleanly() {
        // Mixed rows (like Cloudflare template permissions): blank marker cell for Done.
        let mixed = vec![
            Choice::new("Done").detail("save 1 permission"),
            Choice::new("DNS")
                .detail("zone")
                .state(Tone::Good, "Zone DNS Edit"),
            Choice::new("Workers").detail("account"),
        ];
        let lines = picker(true).lines(PLAIN, &mixed, &State::new(&mixed, &[], Some(0)), 3, 80);
        assert_eq!(
            lines[6..9],
            [
                "  ›   Done      save 1 permission",
                "    ● DNS       zone                Zone DNS Edit",
                "      Workers   account",
            ]
        );

        // No state anywhere (like `fob add`): no blank marker column is reserved.
        let stateless = vec![
            Choice::new("AWS").detail("Identity Center · console · IAM user"),
            Choice::new("Azure").detail("Entra ID"),
        ];
        let lines = picker(true).lines(
            PLAIN,
            &stateless,
            &State::new(&stateless, &[], Some(0)),
            2,
            80,
        );
        assert_eq!(
            lines[6..8],
            [
                "  › AWS     Identity Center · console · IAM user",
                "    Azure   Entra ID",
            ]
        );
    }

    #[test]
    fn lines_take_one_row_each_and_stay_as_many() {
        let choices = choices();
        for search in [true, false] {
            for query in ["", "acme", "zzz"] {
                let mut state = State::new(&choices, &[], None);
                state.query = query.to_string();
                state.filter(&choices, &[]);
                for cols in 1..=120 {
                    let lines = picker(search).lines(PLAIN, &choices, &state, 3, cols);
                    assert_eq!(lines.len(), 3 + chrome(search, false));
                    for line in lines {
                        assert!(measure_text_width(&line) <= cols, "{cols}: {line:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn help_explains_only_the_choice_under_the_cursor() {
        let choices = vec![
            Choice::new("OAuth")
                .detail("default")
                .help("In the browser."),
            Choice::new("Token").help("You paste it."),
            Choice::new("None"),
        ];
        let mut state = State::new(&choices, &[], None);
        for help in ["  In the browser.", "  You paste it.", "  "] {
            for cols in [10, 80] {
                let lines = picker(false).lines(PLAIN, &choices, &state, 3, cols);
                assert_eq!(lines.len(), 3 + chrome(false, true));
                assert_eq!(lines[10], fit(help, cols));
                assert!(lines.iter().all(|l| measure_text_width(l) <= cols));
            }
            state.step(1, true);
        }
        // Nothing matches, so there is nothing to explain.
        state.query = "zzz".to_string();
        state.filter(&choices, &[]);
        let lines = picker(true).lines(PLAIN, &choices, &state, 3, 80);
        assert_eq!(lines.len(), 3 + chrome(true, true));
        assert_eq!(lines[10], "  ");
    }

    #[test]
    fn typing_filters_by_every_word_in_both_columns() {
        let choices = choices();
        let found = |query: &str| {
            let mut state = State::new(&choices, &[], None);
            state.query = query.to_string();
            state.filter(&choices, &[]);
            state.found
        };
        assert_eq!(found(""), [0, 1, 2]);
        assert_eq!(found("acm"), [1]);
        assert_eq!(found("center acme"), [1]);
        assert_eq!(found("octocat"), [0]);
        assert!(found("acme octocat").is_empty());
        assert!(found("acemc").is_empty());

        let with_kw = [
            Choice::new("AWS")
                .detail("Identity Center")
                .keywords("aws-sso aws-login"),
            Choice::new("GitHub").detail("OAuth").keywords("gh git"),
        ];
        let mut state = State::new(&with_kw, &[], None);
        state.query = "aws-sso".to_string();
        state.filter(&with_kw, &[]);
        assert_eq!(state.found, [0]);
        state.query = "gh".to_string();
        state.filter(&with_kw, &[]);
        assert_eq!(state.found, [1]);
    }

    #[test]
    fn whole_words_match_before_starts_and_text_inside() {
        let choices = ["x/brdcst-dev", "x/csteam", "x/org-cs-dev", "x/prod"].map(Choice::new);
        let mut state = State::new(&choices, &[], None);
        state.query = "CS".to_string();
        state.filter(&choices, &[]);
        assert_eq!(state.found, [2, 1, 0]);
        assert_eq!(
            matches(&choices[2], "dev cs"),
            Some((0, vec![9, 10, 11, 6, 7]))
        );
        assert_eq!(matches(&choices[3], " / "), Some((0, vec![])));
    }

    #[test]
    fn sorting_orders_the_list_and_then_the_matches() {
        let choices = choices();
        let sorts = [
            Sort::by_key("recent use", &choices, |_| 0),
            Sort::by_key("name", &choices, |c| c.name.clone()),
        ];
        let mut state = State::new(&choices, &sorts, None);
        assert_eq!(state.found, [0, 1, 2]);
        // The best match comes first until an order is chosen.
        state.query = "c".to_string();
        state.filter(&choices, &sorts);
        assert_eq!(state.found.len(), 3);
        state.sort = 1;
        state.sorted = true;
        state.filter(&choices, &sorts);
        assert_eq!(state.found, [1, 2, 0]);
    }

    #[test]
    fn moving_wraps_and_keeps_the_cursor_in_view() {
        let choices = vec![Choice::new("a"); 10];
        let mut state = State::new(&choices, &[], None);
        state.step(-1, true);
        state.scroll(4);
        assert_eq!((state.cursor, state.top), (9, 6));
        state.step(1, true);
        state.scroll(4);
        assert_eq!((state.cursor, state.top), (0, 0));
        state.step(4, false);
        state.scroll(4);
        assert_eq!((state.cursor, state.top), (4, 1));
        state.step(40, false);
        state.scroll(4);
        assert_eq!((state.cursor, state.top), (9, 6));
    }
}
