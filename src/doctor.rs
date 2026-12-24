//! Checks the usual developer tools, disk space and SSH keys.

use std::path::Path;
use std::thread;
use std::time::Duration;

use clap::ValueEnum;
use serde::Serialize;

use crate::run::{self, Fail};
use crate::text::{Text, Tone, pad};
use crate::{env, git};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// Not installed. Only a failure when it was asked for with `--need`.
    Missing,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub version: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Tool {
    Git,
    Node,
    Rust,
    Python,
    Docker,
    Ssh,
}

/// The first word that looks like a version: `git version 2.43.0` gives `2.43.0`.
fn version(output: &str) -> Option<String> {
    let words = output.lines().next()?.split_whitespace();
    let words = words.map(|w| w.trim_start_matches('v').trim_end_matches([',', ';', ')']));
    let looks_right = |w: &&str| w.starts_with(|c: char| c.is_ascii_digit()) && w.contains('.');
    words.into_iter().find(looks_right).map(str::to_owned)
}

enum Answer {
    Version(String),
    Missing,
    Broken(String),
}

fn ask(program: &str, args: &[&str]) -> Answer {
    match run::run(program, args, Duration::from_secs(10)) {
        Ok(out) if out.ok() => match version(&out.text()) {
            Some(v) => Answer::Version(v),
            None => Answer::Broken(format!("{program} gave no version")),
        },
        Ok(out) => match out.code {
            Some(code) => Answer::Broken(format!("{program} stopped with code {code}")),
            None => Answer::Broken(format!("{program} crashed")),
        },
        Err(Fail::NotFound) => Answer::Missing,
        Err(Fail::TimedOut) => Answer::Broken(format!("{program} did not answer in 10 seconds")),
        Err(Fail::CannotStart) => Answer::Broken(format!("{program} cannot be started")),
    }
}

fn check(name: &str, status: Status, version: Option<String>, detail: impl Into<String>) -> Check {
    Check { name: name.into(), status, version, detail: detail.into() }
}

/// A program that should come with a second one, such as node with npm.
fn pair(name: &str, first: Answer, second: impl FnOnce() -> Answer, label: &str) -> Check {
    let v = match first {
        Answer::Version(v) => v,
        Answer::Missing => return check(name, Status::Missing, None, "not installed"),
        Answer::Broken(why) => return check(name, Status::Fail, None, why),
    };
    match second() {
        Answer::Version(w) => check(name, Status::Pass, Some(v), format!("{label} {w}")),
        Answer::Missing => check(name, Status::Warn, Some(v), format!("{label} not found")),
        Answer::Broken(why) => check(name, Status::Warn, Some(v), why),
    }
}

fn check_git() -> Check {
    let v = match ask("git", &["--version"]) {
        Answer::Version(v) => v,
        Answer::Missing => return check("Git", Status::Missing, None, "not installed"),
        Answer::Broken(why) => return check("Git", Status::Fail, None, why),
    };
    let settings = git::settings(Path::new(".")).unwrap_or_default();
    let get = |key| settings.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    match (get("user.name"), get("user.email")) {
        (Some(name), Some(_)) => check("Git", Status::Pass, Some(v), format!("commits as {name}")),
        (None, _) => check("Git", Status::Warn, Some(v), "user.name is not set"),
        _ => check("Git", Status::Warn, Some(v), "user.email is not set"),
    }
}

fn check_python() -> Check {
    // On Windows, python3 may be a placeholder that only opens the Store.
    let mut broken = None;
    for program in ["python3", "python", "py"] {
        match ask(program, &["--version"]) {
            Answer::Missing => {}
            Answer::Broken(why) => broken = broken.or(Some(why)),
            found => {
                let pip = || match ask(program, &["-m", "pip", "--version"]) {
                    Answer::Broken(_) => Answer::Missing,
                    other => other,
                };
                return pair("Python", found, pip, "pip");
            }
        }
    }
    match broken {
        Some(why) if !cfg!(windows) => check("Python", Status::Fail, None, why),
        _ => check("Python", Status::Missing, None, "not installed"),
    }
}

fn check_docker() -> Check {
    let client = ask("docker", &["--version"]);
    let server = || ask("docker", &["version", "--format", "{{.Server.Version}}"]);
    let mut c = pair("Docker", client, server, "engine");
    if c.status == Status::Warn {
        c.detail = "installed, but its engine is not running or not reachable".into();
    }
    c
}

fn check_disk() -> Check {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let here = std::env::current_dir().unwrap_or_default();
    let disk = disks
        .iter()
        .flat_map(|disks| disks.iter())
        .filter(|d| here.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len());
    let Some(disk) = disk else {
        return check("Disk", Status::Warn, None, "could not tell how much space is free here");
    };
    let gb = disk.available_space() as f64 / (1u64 << 30) as f64;
    let status = match gb {
        10.0.. => Status::Pass,
        2.0.. => Status::Warn,
        _ => Status::Fail,
    };
    check("Disk", status, None, format!("{gb:.1} GB free on {}", disk.mount_point().display()))
}

fn check_ssh() -> Check {
    let keys = env::ssh_keys();
    let warnings = keys.iter().filter(|k| k.warning.is_some()).count();
    match (keys.len(), warnings) {
        (0, _) => check("SSH keys", Status::Missing, None, "none in ~/.ssh"),
        (n, 0) => check("SSH keys", Status::Pass, None, format!("{n} in ~/.ssh")),
        (n, w) => {
            let detail = format!("{w} of {n} need a look: devpulse env ssh");
            check("SSH keys", Status::Warn, None, detail)
        }
    }
}

pub fn collect(need: &[Tool]) -> Vec<Check> {
    type Entry = (Option<Tool>, fn() -> Check);
    let checks: [Entry; 7] = [
        (Some(Tool::Git), check_git),
        (Some(Tool::Node), || pair("Node.js", ask("node", &["--version"]), || ask("npm", &["--version"]), "npm")),
        (Some(Tool::Rust), || pair("Rust", ask("rustc", &["--version"]), || ask("cargo", &["--version"]), "cargo")),
        (Some(Tool::Python), check_python),
        (Some(Tool::Docker), check_docker),
        (None, check_disk),
        (Some(Tool::Ssh), check_ssh),
    ];
    thread::scope(|s| {
        let running: Vec<_> = checks.iter().map(|(tool, f)| (tool, s.spawn(f))).collect();
        let done = running.into_iter().map(|(tool, handle)| {
            let mut c = handle.join().expect("a check panicked");
            if c.status == Status::Missing && tool.is_some_and(|t| need.contains(&t)) {
                c.status = Status::Fail;
            }
            c
        });
        done.collect()
    })
}

pub fn failed(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.status == Status::Fail)
}

pub fn report(checks: &[Check]) -> Text {
    let mut t = Text::new("Developer tools");
    for c in checks {
        let (tone, word) = match c.status {
            Status::Pass => (Tone::Good, "ok"),
            Status::Warn => (Tone::Warn, "look"),
            Status::Fail => (Tone::Bad, "FAIL"),
            Status::Missing => (Tone::Dim, "-"),
        };
        t.line([
            (tone, pad(&format!("  {word}"), 8)),
            (Tone::Strong, pad(&c.name, 10)),
            (Tone::Plain, pad(c.version.as_deref().unwrap_or(""), 20)),
            (if c.status == Status::Pass { Tone::Dim } else { tone }, c.detail.clone()),
        ]);
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        for (line, v) in [
            ("git version 2.51.0.windows.1", "2.51.0.windows.1"),
            ("git version 2.39.5 (Apple Git-154)", "2.39.5"),
            ("v22.11.0", "22.11.0"),
            ("rustc 1.89.0 (29483883e 2025-08-04)", "1.89.0"),
            ("Docker version 27.1.1, build 6312585", "27.1.1"),
            ("pip 24.0 from /usr/lib/python3/dist-packages/pip (python 3.12)", "24.0"),
        ] {
            assert_eq!(version(line).as_deref(), Some(v));
        }
        assert_eq!(version("Python was not found; run without arguments"), None);
        assert_eq!(version(""), None);
    }

    #[test]
    fn a_missing_tool_only_fails_when_needed() {
        let missing = || pair("X", ask("no-such-program", &["--version"]), || Answer::Missing, "y");
        assert_eq!(missing().status, Status::Missing);
        assert!(!failed(&[missing()]));
        // These tests need cargo and git, so both are here.
        let checks = collect(&[Tool::Rust]);
        assert_eq!(checks.len(), 7);
        let rust = checks.iter().find(|c| c.name == "Rust").unwrap();
        assert_eq!(rust.status, Status::Pass, "{rust:?}");
        assert!(report(&checks).plain().contains("Rust"));
    }
}
