//! Starts other programs, with a time limit.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Fail {
    NotFound,
    TimedOut,
    CannotStart,
}

/// Looks a program up in PATH. Unlike `Command`, this also finds `npm.cmd` on Windows,
/// and it never takes a program from the current folder.
pub fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).filter(|d| d.is_absolute()).find_map(|dir| find_in(&dir, name))
}

pub fn find_in(dir: &Path, name: &str) -> Option<PathBuf> {
    if cfg!(windows) {
        let endings = ["exe", "cmd", "bat"];
        endings.iter().map(|e| dir.join(format!("{name}.{e}"))).find(|p| {
            // The Store's placeholders are links that `metadata` cannot follow.
            std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir())
        })
    } else {
        Some(dir.join(name)).filter(|p| is_program(p))
    }
}

#[cfg(unix)]
fn is_program(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(path: &Path) -> bool {
    path.is_file()
}

pub fn run<S: AsRef<OsStr>>(name: &str, args: &[S], limit: Duration) -> Result<Output, Fail> {
    run_at(&find(name).ok_or(Fail::NotFound)?, args, limit)
}

pub fn run_at<S: AsRef<OsStr>>(program: &Path, args: &[S], limit: Duration) -> Result<Output, Fail> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Fail::CannotStart)?;
    let end = Instant::now() + limit;
    let mut pipe = child.stdout.take().expect("stdout is piped");
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stdout = Vec::new();
        let _ = pipe.read_to_end(&mut stdout);
        let _ = send.send(stdout);
    });
    let stdout = receive.recv_timeout(limit);
    while stdout.is_ok() && Instant::now() < end {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(Output { code: status.code(), stdout: stdout.unwrap_or_default() });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    // The program is ours and did not finish in time.
    let _ = child.kill();
    let _ = child.wait();
    Err(Fail::TimedOut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_runs() {
        let out = run("cargo", &["--version"], Duration::from_secs(20)).unwrap();
        assert!(out.ok() && out.text().starts_with("cargo "));
        let none = run("no-such-program-here", &["x"], Duration::from_secs(1));
        assert_eq!(none.err(), Some(Fail::NotFound));
    }

    #[test]
    fn stops_a_program_that_hangs() {
        let start = Instant::now();
        let limit = Duration::from_millis(300);
        let out = if cfg!(windows) { run("ping", &["-n", "20", "127.0.0.1"], limit) } else { run("sleep", &["20"], limit) };
        assert_eq!(out.err(), Some(Fail::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(windows)]
    #[test]
    fn finds_cmd_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("npm.cmd"), "@echo 10.9.0\r\n").unwrap();
        let npm = find_in(dir.path(), "npm").unwrap();
        assert_eq!(run_at(&npm, &["--version"], Duration::from_secs(10)).unwrap().text(), "10.9.0");
    }
}
