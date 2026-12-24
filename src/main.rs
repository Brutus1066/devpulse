//! devpulse: checks a dev machine from one program.

mod cli;
mod convert;
mod doctor;
mod env;
mod git;
mod http;
mod ports;
mod run;
mod sweep;
mod text;
mod tui;

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser};
use serde::Serialize;

use cli::{Cli, Command};
use text::{Text, Tone};

const FINE: u8 = 0;
const FOUND: u8 = 1;
const COULD_NOT: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.color {
        clap::ColorChoice::Auto => anstream::ColorChoice::Auto,
        clap::ColorChoice::Always => anstream::ColorChoice::Always,
        clap::ColorChoice::Never => anstream::ColorChoice::Never,
    }
    .write_global();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        // Someone closed the pipe, as `head` does. That is not a mistake.
        Err(e) if e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) => ExitCode::SUCCESS,
        Err(e) => {
            let mut t = Text::default();
            t.line([(Tone::Bad, "error: ".to_owned()), (Tone::Plain, format!("{e:#}"))]);
            let _ = t.write(&mut anstream::stderr());
            ExitCode::from(COULD_NOT)
        }
    }
}

/// Prints a report, or the data behind it.
fn show(json: bool, data: &impl Serialize, report: impl FnOnce() -> Text) -> Result<()> {
    if json {
        let mut out = io::stdout().lock();
        serde_json::to_writer_pretty(&mut out, data).map_err(io::Error::from)?;
        writeln!(out)?;
    } else {
        report().write(&mut anstream::stdout())?;
    }
    Ok(())
}

fn run(cli: Cli) -> Result<u8> {
    let json = cli.json;
    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    let Some(command) = cli.command else {
        if terminal && !json {
            tui::run()?;
        } else {
            Cli::command().print_help()?;
        }
        return Ok(FINE);
    };
    match command {
        Command::Doctor { need } => {
            let checks = doctor::collect(&need);
            show(json, &checks, || doctor::report(&checks))?;
            Ok(if doctor::failed(&checks) { FOUND } else { FINE })
        }
        Command::Ports { port, scan_range } => {
            let mut list = ports::list()?;
            if let Some(port) = port {
                list.retain(|p| p.port == port);
            }
            if let Some((first, last)) = scan_range {
                list.retain(|p| (first..=last).contains(&p.port));
            }
            let none = list.is_empty();
            let list = if scan_range.is_some() { ports::probe(list) } else { ports::unprobed(list) };
            show(json, &list, || ports::report(&list))?;
            Ok(if none && port.is_some() { FOUND } else { FINE })
        }
        Command::Env { section } => {
            let report = env::collect(section, &std::env::current_dir()?);
            show(json, &report, || env::report(&report))?;
            Ok(FINE)
        }
        Command::Sweep { path, yes, min_size } => {
            let found = sweep::scan(&path, min_size)?;
            show(json, &found, || sweep::report(&found))?;
            let complete = found.unreadable.is_empty();
            let deleted = if found.entries.is_empty() || json {
                true
            } else if yes {
                delete(&found.entries, (0..found.entries.len()).collect())?
            } else if terminal {
                ask_and_delete(&found.entries)?
            } else {
                true
            };
            Ok(if complete && deleted { FINE } else { COULD_NOT })
        }
        Command::Http { url, method, headers, data, follow } => {
            let outcome = http::fetch(&http::Request { url, method, headers, data, follow })?;
            show(json, &outcome, || http::report(&outcome))?;
            Ok(FINE)
        }
        Command::Convert { input, to, from, output, force } => {
            let mut done = convert::convert(&input, from, to)?;
            if let Some(path) = &output {
                convert::save(path, &done.output, force)?;
                done.output_path = Some(path.display().to_string());
            }
            if json {
                show(true, &done, Text::default)?;
            } else if let Some(path) = &done.output_path {
                let mut t = Text::default();
                t.line([(Tone::Plain, format!("Wrote {path}"))]);
                t.write(&mut anstream::stderr())?;
            } else {
                // Exactly the converted file, so that it can be sent on with > or |.
                io::stdout().lock().write_all(done.output.as_bytes())?;
            }
            Ok(FINE)
        }
        Command::Tui => {
            if !terminal {
                bail!("the dashboard needs a terminal");
            }
            tui::run()?;
            Ok(FINE)
        }
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "devpulse", &mut script);
            io::stdout().lock().write_all(&script)?;
            Ok(FINE)
        }
    }
}

fn ask_and_delete(entries: &[sweep::Entry]) -> Result<bool> {
    print!("\nDelete which? Numbers such as 1,3, or all. Enter keeps everything: ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    match sweep::choose(&answer, entries.len()) {
        Ok(picked) => delete(entries, picked),
        Err(why) => bail!("{why}. Nothing was deleted"),
    }
}

/// Returns whether everything picked is gone.
fn delete(entries: &[sweep::Entry], picked: Vec<usize>) -> Result<bool> {
    let mut all = true;
    let mut t = Text::default();
    t.blank();
    if picked.is_empty() {
        t.line([(Tone::Plain, "Nothing was deleted.")]);
    }
    for entry in picked.into_iter().map(|i| &entries[i]) {
        match sweep::delete(entry) {
            Ok(()) => t.line([(Tone::Good, "deleted  "), (Tone::Plain, &entry.path)]),
            Err(e) => {
                all = false;
                let why = format!("{} ({e:#})", entry.path);
                t.line([(Tone::Bad, "failed   "), (Tone::Plain, &why)]);
            }
        }
    }
    t.write(&mut anstream::stdout())?;
    Ok(all)
}
