//! The dashboard. It shows the same reports as the command line and changes nothing.

use std::path::Path;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use anyhow::Result;
use clap::ValueEnum;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};

use crate::text::{Text, Tone, clean, wrap};
use crate::{convert, doctor, env, http, ports, sweep};

struct Tool {
    name: &'static str,
    about: &'static str,
    /// Asked before it starts. Nothing is contacted or read until then.
    question: Option<&'static str>,
    run: fn(&str) -> Result<Text>,
}

const TOOLS: [Tool; 6] = [
    Tool {
        name: "Doctor",
        about: "Git, Node.js, Rust, Python, Docker, disk space and SSH keys",
        question: None,
        run: |_| Ok(doctor::report(&doctor::collect(&[]))),
    },
    Tool {
        name: "Ports",
        about: "which programs listen on which TCP ports",
        question: None,
        run: |_| Ok(ports::report(&ports::unprobed(ports::list()?))),
    },
    Tool {
        name: "Environment",
        about: "PATH, variables, .env files, git settings and SSH keys",
        question: None,
        run: |_| Ok(env::report(&env::collect(None, &std::env::current_dir()?))),
    },
    Tool {
        name: "Sweep",
        about: "build leftovers that can be made again",
        question: Some("Folder to look in"),
        run: |path| {
            let found = sweep::scan(Path::new(path), 1 << 20)?;
            let mut t = sweep::report(&found);
            if !found.entries.is_empty() {
                t.blank();
                t.note(Tone::Dim, &format!("To delete some of these: devpulse sweep \"{path}\""));
            }
            Ok(t)
        },
    },
    Tool {
        name: "HTTP",
        about: "time one request, step by step",
        question: Some("Web address"),
        run: |url| {
            let url = if url.contains("://") { url.to_owned() } else { format!("https://{url}") };
            let request = http::Request { url, method: None, headers: vec![], data: None, follow: true };
            Ok(http::report(&http::fetch(&request)?))
        },
    },
    Tool {
        name: "Convert",
        about: "show a config file as JSON, YAML, TOML or .env",
        question: Some("File and format, such as config.yaml json"),
        run: |answer| {
            let (path, to) = answer.rsplit_once(' ').ok_or_else(|| anyhow::anyhow!("type the file, a space, and the format"))?;
            let to = convert::Format::from_str(to, true).map_err(|_| anyhow::anyhow!("the format is one of json, yaml, toml, env"))?;
            let done = convert::convert(Path::new(path.trim()), None, to)?;
            let mut t = Text::new(&format!("{} as {to:?}", done.input_path));
            for line in done.output.lines() {
                t.line([(Tone::Plain, line)]);
            }
            Ok(t)
        },
    },
];

enum Screen {
    Menu,
    Ask,
    Working(Receiver<Text>),
    Result(Text),
}

struct App {
    screen: Screen,
    tool: usize,
    answers: [String; TOOLS.len()],
    scroll: usize,
    /// How far the result can scroll; known once it has been drawn.
    end: usize,
    page: usize,
    quit: bool,
}

impl App {
    fn new() -> Self {
        let mut answers = [const { String::new() }; TOOLS.len()];
        answers[3] = ".".into();
        Self { screen: Screen::Menu, tool: 0, answers, scroll: 0, end: 0, page: 1, quit: false }
    }

    fn open(&mut self, tool: usize) {
        self.tool = tool;
        match TOOLS[tool].question {
            Some(_) => self.screen = Screen::Ask,
            None => self.start(),
        }
    }

    /// Works in the background, so that the keys keep working.
    fn start(&mut self) {
        let (send, receive) = channel();
        let run = TOOLS[self.tool].run;
        let answer = self.answers[self.tool].trim().to_owned();
        std::thread::spawn(move || {
            let text = run(&answer).unwrap_or_else(|e| {
                let mut t = Text::new("That did not work");
                t.note(Tone::Bad, &format!("{e:#}"));
                t
            });
            // Nobody waits any more when you went back in the meantime.
            let _ = send.send(text);
        });
        self.scroll = 0;
        self.screen = Screen::Working(receive);
    }

    fn collect(&mut self) {
        let Screen::Working(receive) = &self.screen else { return };
        match receive.try_recv() {
            Ok(text) => self.screen = Screen::Result(text),
            Err(TryRecvError::Disconnected) => {
                self.screen = Screen::Result(Text::new("That stopped unexpectedly"));
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    fn key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if let Screen::Ask = self.screen {
            let answer = &mut self.answers[self.tool];
            match key.code {
                KeyCode::Esc => self.screen = Screen::Menu,
                KeyCode::Enter if !answer.trim().is_empty() => self.start(),
                KeyCode::Backspace => {
                    answer.pop();
                }
                KeyCode::Char('u') if control => answer.clear(),
                KeyCode::Char(c) if !control || key.modifiers.contains(KeyModifiers::ALT) => {
                    answer.push(c);
                }
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char(c @ '1'..='6') => self.open(c as usize - '1' as usize),
            KeyCode::Tab => self.open((self.tool + 1) % TOOLS.len()),
            KeyCode::BackTab => self.open((self.tool + TOOLS.len() - 1) % TOOLS.len()),
            code if matches!(self.screen, Screen::Menu) => match code {
                KeyCode::Down | KeyCode::Char('j') => self.tool = (self.tool + 1) % TOOLS.len(),
                KeyCode::Up | KeyCode::Char('k') => {
                    self.tool = (self.tool + TOOLS.len() - 1) % TOOLS.len();
                }
                KeyCode::Enter => self.open(self.tool),
                _ => {}
            },
            KeyCode::Esc | KeyCode::Backspace => self.screen = Screen::Menu,
            KeyCode::Char('r') if matches!(self.screen, Screen::Result(_)) => self.start(),
            KeyCode::Down | KeyCode::Char('j') => self.scroll += 1,
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.scroll += self.page,
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(self.page),
            KeyCode::Home => self.scroll = 0,
            KeyCode::End => self.scroll = self.end,
            _ => {}
        }
        self.scroll = self.scroll.min(self.end);
    }
}

pub fn run() -> Result<()> {
    // Also puts the terminal back when something panics.
    let mut terminal = ratatui::try_init()?;
    let mut app = App::new();
    let result = (|| {
        while !app.quit {
            app.collect();
            terminal.draw(|f| draw(f, &mut app))?;
            if event::poll(Duration::from_millis(100))?
                && let Event::Key(key) = event::read()?
                && key.kind != KeyEventKind::Release
            {
                app.key(key);
            }
        }
        Ok(())
    })();
    ratatui::try_restore()?;
    result
}

fn style(tone: Tone) -> Style {
    let bold = Modifier::BOLD;
    match tone {
        Tone::Plain => Style::new(),
        Tone::Strong => Style::new().add_modifier(bold),
        Tone::Dim => Style::new().add_modifier(Modifier::DIM),
        Tone::Good => Style::new().fg(Color::Green),
        Tone::Warn => Style::new().fg(Color::Yellow),
        Tone::Bad => Style::new().fg(Color::Red).add_modifier(bold),
        Tone::Accent => Style::new().fg(Color::Cyan).add_modifier(bold),
    }
}

fn styled(line: &crate::text::Line) -> Line<'static> {
    line.iter().map(|(tone, part)| Span::styled(part.clone(), style(*tone))).collect()
}

fn draw(f: &mut Frame, app: &mut App) {
    let [top, body, bottom] = Layout::vertical([Constraint::Length(2), Constraint::Min(1), Constraint::Length(1)]).areas(f.area());
    let tabs = TOOLS.iter().enumerate().flat_map(|(i, tool)| {
        let here = i == app.tool && !matches!(app.screen, Screen::Menu);
        let tone = if here { Tone::Accent } else { Tone::Dim };
        [Span::styled(format!("{} {}", i + 1, tool.name), style(tone)), Span::raw("   ")]
    });
    let title = Span::styled(" devpulse   ", style(Tone::Strong));
    f.render_widget(Line::from_iter([title].into_iter().chain(tabs)), top);

    let block = Block::bordered().border_style(style(Tone::Dim));
    let inner = block.inner(body);
    f.render_widget(block, body);
    let keys = match &app.screen {
        Screen::Menu => {
            f.render_widget(menu(app.tool), inner);
            "up/down choose   Enter open   1-6 go to   q quit".to_owned()
        }
        Screen::Ask => {
            ask(f, inner, app);
            "Enter start   Ctrl+U clear   Esc back".to_owned()
        }
        Screen::Working(_) => {
            f.render_widget(Paragraph::new("\n  Working..."), inner);
            "Esc back   q quit".to_owned()
        }
        Screen::Result(text) => {
            let lines: Vec<_> = text.lines.iter().flat_map(|l| wrap(l, inner.width as usize)).collect();
            app.page = (inner.height as usize).max(1);
            app.end = lines.len().saturating_sub(app.page);
            app.scroll = app.scroll.min(app.end);
            let shown = lines.iter().skip(app.scroll).take(app.page).map(styled);
            f.render_widget(Paragraph::new(shown.collect::<Vec<_>>()), inner);
            let more = match app.end {
                0 => String::new(),
                _ => format!("   line {} of {}", app.scroll + 1, lines.len()),
            };
            format!("up/down scroll   r again   Tab next   Esc back   q quit{more}")
        }
    };
    f.render_widget(Span::styled(format!(" {keys}"), style(Tone::Dim)), bottom);
}

fn menu(chosen: usize) -> Paragraph<'static> {
    let mut lines = vec![Line::default()];
    for (i, tool) in TOOLS.iter().enumerate() {
        let (mark, tone) = if i == chosen { (">", Tone::Accent) } else { (" ", Tone::Strong) };
        lines.push(Line::from(vec![
            Span::styled(format!(" {mark} {}  {:<13}", i + 1, tool.name), style(tone)),
            Span::styled(tool.about, style(Tone::Dim)),
        ]));
        lines.push(Line::default());
    }
    Paragraph::new(lines)
}

fn ask(f: &mut Frame, area: Rect, app: &App) {
    let question = TOOLS[app.tool].question.unwrap_or_default();
    let answer = clean(&app.answers[app.tool]);
    // Keeps the end in view, where the typing happens.
    let room = (area.width as usize).saturating_sub(6);
    let hidden = answer.chars().count().saturating_sub(room);
    let answer: String = answer.chars().skip(hidden).collect();
    let lines = vec![
        Line::default(),
        Line::styled(format!("  {question}"), style(Tone::Strong)),
        Line::default(),
        Line::from(vec![Span::styled("  > ", style(Tone::Accent)), Span::raw(answer), Span::styled("_", style(Tone::Accent))]),
    ];
    f.render_widget(Paragraph::new(lines), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        terminal.backend().to_string()
    }

    fn press(app: &mut App, code: KeyCode) {
        app.key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn wait(app: &mut App) {
        for _ in 0..600 {
            app.collect();
            if matches!(app.screen, Screen::Result(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("no result after 30 seconds");
    }

    #[test]
    fn menu_to_result_and_back() {
        let mut app = App::new();
        assert!(screen(&mut app, 80, 20).contains("> 1  Doctor"));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert!(screen(&mut app, 80, 20).contains("Working..."));
        wait(&mut app);
        assert!(screen(&mut app, 80, 20).contains("Listening TCP ports"));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Menu));
        press(&mut app, KeyCode::Char('q'));
        assert!(app.quit);
    }

    #[test]
    fn moving_past_a_tool_with_a_question_starts_nothing() {
        let mut app = App::new();
        press(&mut app, KeyCode::Char('4'));
        assert!(matches!(app.screen, Screen::Ask));
        // Letters are typed here, not commands.
        press(&mut app, KeyCode::Char('q'));
        assert_eq!(app.answers[3], ".q");
        assert!(!app.quit);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Tab);
        assert!(matches!(app.screen, Screen::Ask) && app.tool == 4);
        press(&mut app, KeyCode::Enter); // no address typed
        assert!(matches!(app.screen, Screen::Ask));
    }

    #[test]
    fn converts_and_shows_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("my config.yaml");
        std::fs::write(&file, "name: devpulse\n").unwrap();
        let mut app = App::new();
        app.open(5);
        app.answers[5] = format!("{} toml", file.display());
        press(&mut app, KeyCode::Enter);
        wait(&mut app);
        assert!(screen(&mut app, 200, 20).contains("name = \"devpulse\""));
        app.open(5);
        app.answers[5] = "nothing-here.yaml json".into();
        press(&mut app, KeyCode::Enter);
        wait(&mut app);
        assert!(screen(&mut app, 200, 20).contains("cannot read nothing-here.yaml"));
    }

    #[test]
    fn scrolling_stops_at_the_ends() {
        let mut text = Text::default();
        for i in 1..=50 {
            text.line([(Tone::Plain, format!("line-{i} {}", "x".repeat(30)))]);
        }
        let mut app = App::new();
        app.screen = Screen::Result(text);
        assert!(screen(&mut app, 80, 13).contains("line-1 "));
        press(&mut app, KeyCode::End);
        assert!(screen(&mut app, 80, 13).contains("line-50 "));
        press(&mut app, KeyCode::PageDown);
        assert!(screen(&mut app, 80, 13).contains("line-50 "));
        // Narrow: every line now takes two rows, and the end is still reachable.
        press(&mut app, KeyCode::End);
        screen(&mut app, 25, 13);
        press(&mut app, KeyCode::End);
        assert!(screen(&mut app, 25, 13).contains("line-50 "));
    }

    #[test]
    fn draws_at_any_size() {
        for (w, h) in [(1, 1), (5, 3), (20, 6), (300, 100)] {
            let mut app = App::new();
            screen(&mut app, w, h);
            app.open(3);
            screen(&mut app, w, h);
            app.screen = Screen::Result(Text::new("a title"));
            screen(&mut app, w, h);
        }
    }
}
