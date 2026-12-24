//! A report as plain data, so that the terminal output and the dashboard show the same thing.

use std::io::{self, Write};

use anstyle::{AnsiColor, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Strong,
    Dim,
    Good,
    Warn,
    Bad,
    Accent,
}

pub type Line = Vec<(Tone, String)>;

#[derive(Debug, Default, Clone)]
pub struct Text {
    pub lines: Vec<Line>,
}

impl Text {
    /// Starts a report with its title.
    pub fn new(title: &str) -> Self {
        let mut text = Self::default();
        text.line([(Tone::Strong, title)]);
        text.blank();
        text
    }

    /// Adds a line. Everything shown passes through here, so this is where control
    /// characters from file names, servers and programs are made harmless.
    pub fn line<S: AsRef<str>, const N: usize>(&mut self, parts: [(Tone, S); N]) {
        self.push(parts.into_iter().map(|(t, s)| (t, s.as_ref().to_owned())).collect());
    }

    pub fn push(&mut self, parts: Line) {
        self.lines.push(parts.into_iter().map(|(t, s)| (t, clean(&s))).collect());
    }

    pub fn blank(&mut self) {
        self.lines.push(Vec::new());
    }

    pub fn heading(&mut self, title: &str) {
        if self.lines.last().is_some_and(|l| !l.is_empty()) {
            self.blank();
        }
        self.line([(Tone::Accent, title)]);
    }

    pub fn note(&mut self, tone: Tone, note: &str) {
        self.line([(tone, format!("  {note}"))]);
    }

    pub fn write(&self, out: &mut dyn Write) -> io::Result<()> {
        for line in &self.lines {
            for (tone, part) in line {
                let style = style(*tone);
                write!(out, "{style}{part}{style:#}")?;
            }
            writeln!(out)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn plain(&self) -> String {
        let lines = self.lines.iter();
        lines.map(|l| l.iter().map(|(_, s)| s.as_str()).collect::<String>() + "\n").collect()
    }
}

fn style(tone: Tone) -> Style {
    let color = |c: AnsiColor| c.on_default();
    match tone {
        Tone::Plain => Style::new(),
        Tone::Strong => Style::new().bold(),
        Tone::Dim => Style::new().dimmed(),
        Tone::Good => color(AnsiColor::Green),
        Tone::Warn => color(AnsiColor::Yellow),
        Tone::Bad => color(AnsiColor::Red).bold(),
        Tone::Accent => color(AnsiColor::Cyan).bold(),
    }
}

/// Shows control characters and invisible direction marks as `\u{..}` instead of sending
/// them to the terminal.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push(' '),
            c if c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') => {
                out.extend(c.escape_unicode());
            }
            c => out.push(c),
        }
    }
    out
}

/// Pads to a width in terminal columns.
pub fn pad(s: &str, width: usize) -> String {
    let s = clean(s);
    let missing = width.saturating_sub(s.width());
    s + &" ".repeat(missing)
}

/// Breaks a line so that no part is wider than `width` columns.
pub fn wrap(line: &Line, width: usize) -> Vec<Line> {
    let width = width.max(2);
    let mut lines = vec![Line::new()];
    let mut used = 0;
    for (tone, part) in line {
        let mut piece = String::new();
        for c in part.chars() {
            let w = c.width().unwrap_or(0);
            if used + w > width {
                lines.last_mut().unwrap().push((*tone, std::mem::take(&mut piece)));
                lines.push(Line::new());
                used = 0;
            }
            piece.push(c);
            used += w;
        }
        lines.last_mut().unwrap().push((*tone, piece));
    }
    lines
}

pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// `1 port`, `2 ports`.
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_never_reach_the_terminal() {
        let mut t = Text::default();
        t.line([(Tone::Plain, "a\x1b[2Jb\r\nc\u{202e}d\u{9b}")]);
        assert_eq!(t.plain(), "a\\u{1b}[2Jb\\u{d}\\u{a}c\\u{202e}d\\u{9b}\n");
    }

    #[test]
    fn sizes() {
        for (bytes, shown) in
            [(0, "0 B"), (1023, "1023 B"), (1024, "1.0 KB"), (1024 * 1024 - 1, "1.0 MB"), (5 << 20, "5.0 MB"), (3 << 40, "3.0 TB")]
        {
            assert_eq!(size(bytes), shown);
        }
    }

    #[test]
    fn padding_and_wrapping_count_columns() {
        assert_eq!(pad("日本", 6), "日本  ");
        assert_eq!(pad("long", 2), "long");
        let line = vec![(Tone::Good, "abcd".to_owned()), (Tone::Bad, "ef日".to_owned())];
        let wrapped: Vec<String> = wrap(&line, 5).iter().map(|l| l.iter().map(|p| p.1.as_str()).collect()).collect();
        assert_eq!(wrapped, ["abcde", "f日"]);
    }
}
