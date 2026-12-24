//! The few things devpulse asks git.

use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

use crate::run::{self, Fail, Output};

fn git(folder: &Path, args: &[&OsStr]) -> Result<Output, Fail> {
    // fsmonitor would start a program named in the repository's own settings.
    let mut all: Vec<&OsStr> = ["-c", "core.fsmonitor=false", "-C"].iter().map(OsStr::new).collect();
    all.push(folder.as_os_str());
    all.extend(args);
    run::run("git", &all, Duration::from_secs(20))
}

/// What git knows about a file or folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Not inside a repository.
    NoRepository,
    /// It, or something in it, is in the repository's history or about to be.
    Tracked,
    Ignored,
    NotIgnored,
    /// Inside a repository, but git is missing or refused to answer.
    Unknown,
}

pub fn state(path: &Path) -> State {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return State::Unknown;
    };
    if !folder.ancestors().any(|d| d.join(".git").symlink_metadata().is_ok()) {
        return State::NoRepository;
    }
    let mut literal = std::ffi::OsString::from(":(literal)");
    literal.push(name);
    match git(folder, &["ls-files", "-z", "--"].map(OsStr::new).iter().copied().chain([literal.as_os_str()]).collect::<Vec<_>>()) {
        Ok(out) if out.ok() && !out.stdout.is_empty() => return State::Tracked,
        Ok(out) if out.ok() => {}
        _ => return State::Unknown,
    }
    let mut here = std::ffi::OsString::from("./");
    here.push(name);
    let args = [OsStr::new("check-ignore"), OsStr::new("-q"), OsStr::new("--"), &here];
    match git(folder, &args).map(|o| o.code) {
        Ok(Some(0)) => State::Ignored,
        Ok(Some(1)) => State::NotIgnored,
        _ => State::Unknown,
    }
}

/// git's settings as they apply in a folder. `None` when git is not there.
pub fn settings(folder: &Path) -> Option<Vec<(String, String)>> {
    let out = git(folder, &["config", "--list", "-z"].map(OsStr::new)).ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let pairs = text.split('\0').filter(|e| !e.is_empty());
    Some(pairs.map(|e| e.split_once('\n').unwrap_or((e, "true"))).map(|(k, v)| (k.to_owned(), v.to_owned())).collect())
}

#[cfg(test)]
pub fn test_repo(folder: &Path) {
    let run = |args: &[&str]| {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        assert!(git(folder, &args).unwrap().ok(), "git {args:?}");
    };
    run(&["init", "-q"]);
}

#[cfg(test)]
pub fn test_add(folder: &Path, name: &str) {
    let args = ["add", "-f", "--", name].map(OsStr::new);
    assert!(git(folder, &args).unwrap().ok());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn asks_git_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(dir.join(".env"), "A=1").unwrap();
        test_repo(dir);
        assert_eq!(state(&dir.join(".env")), State::NotIgnored);
        // The kind of rule that reading .gitignore line by line gets wrong.
        fs::write(dir.join(".gitignore"), "*\n!.env.shared\n").unwrap();
        fs::write(dir.join(".env.shared"), "A=1").unwrap();
        assert_eq!(state(&dir.join(".env")), State::Ignored);
        assert_eq!(state(&dir.join(".env.shared")), State::NotIgnored);
        test_add(dir, ".env");
        assert_eq!(state(&dir.join(".env")), State::Tracked);
    }

    #[test]
    fn no_repository() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join(".env"), "A=1").unwrap();
        assert_eq!(state(&tmp.path().join(".env")), State::NoRepository);
    }
}
