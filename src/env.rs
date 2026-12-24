//! PATH, developer variables, `.env` files, git settings and SSH keys.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use data_encoding::BASE64;
use serde::Serialize;
use walkdir::WalkDir;

use crate::text::{Text, Tone, pad};
use crate::{convert, git, run};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Section {
    Path,
    #[value(alias = "dev")]
    Vars,
    Proxy,
    Ci,
    #[value(alias = ".env")]
    Dotenv,
    Git,
    Ssh,
}

#[derive(Debug, Serialize)]
pub struct PathEntry {
    pub index: usize,
    pub path: String,
    pub exists: bool,
    pub duplicate_of: Option<usize>,
    pub tools: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Dotenv {
    pub path: String,
    pub key_count: usize,
    pub gitignored: bool,
    pub git: git::State,
    /// Names only, never values.
    pub sensitive_keys: Vec<String>,
    /// Why it could not be read.
    pub problem: Option<String>,
}

impl Dotenv {
    /// Secrets that are in the repository, or one `git add .` away from it.
    fn at_risk(&self) -> bool {
        matches!(self.git, git::State::Tracked | git::State::NotIgnored) && !self.sensitive_keys.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct Setting {
    pub key: String,
    pub value: Option<String>,
    pub warning: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SshKey {
    pub filename: String,
    pub key_type: String,
    pub bits: Option<u32>,
    pub warning: Option<String>,
}

/// Sections that were not asked for are left out.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_entries: Option<Vec<PathEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_issues: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev_vars: Option<BTreeMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_vars: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_detected: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dotenv_files: Option<Vec<Dotenv>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_config: Option<Vec<Setting>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_keys: Option<Vec<SshKey>>,
}

pub fn collect(only: Option<Section>, folder: &Path) -> Report {
    let wants = |s| only.is_none_or(|o| o == s);
    let mut r = Report::default();
    if wants(Section::Path) {
        let entries = path_entries(&std::env::var_os("PATH").unwrap_or_default());
        r.path_issues = Some(entries.iter().filter(|e| !e.exists || e.duplicate_of.is_some()).count());
        r.path_entries = Some(entries);
    }
    if wants(Section::Vars) {
        let shell = if cfg!(windows) { "COMSPEC" } else { "SHELL" };
        let names = [
            "CARGO_HOME",
            "RUSTUP_HOME",
            "GOPATH",
            "GOROOT",
            "JAVA_HOME",
            "NODE_PATH",
            "VIRTUAL_ENV",
            "CONDA_DEFAULT_ENV",
            "EDITOR",
            "VISUAL",
            shell,
        ];
        r.dev_vars = Some(names.iter().map(|n| (n.to_string(), var(n))).collect());
    }
    if wants(Section::Proxy) {
        let names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
        // Windows does not tell the two spellings apart.
        let names = names.iter().flat_map(|n| {
            let lower = (!cfg!(windows)).then(|| n.to_lowercase());
            [Some(n.to_string()), lower].into_iter().flatten()
        });
        r.proxy_vars = Some(names.filter_map(|n| var(&n).map(|v| (n, hide_login(&v)))).collect());
    }
    if wants(Section::Ci) {
        const CI: [(&str, &str); 7] = [
            ("GITHUB_ACTIONS", "GitHub Actions"),
            ("GITLAB_CI", "GitLab CI"),
            ("JENKINS_URL", "Jenkins"),
            ("TF_BUILD", "Azure DevOps"),
            ("CIRCLECI", "CircleCI"),
            ("TRAVIS", "Travis CI"),
            ("CI", "CI"),
        ];
        let set = |n: &str| var(n).is_some_and(|v| !matches!(v.as_str(), "" | "false" | "0"));
        r.ci_detected = Some(CI.iter().find(|(n, _)| set(n)).map(|(_, name)| name.to_string()));
    }
    if wants(Section::Dotenv) {
        r.dotenv_files = Some(dotenv_files(folder));
    }
    if wants(Section::Git) {
        r.git_config = Some(git_settings(folder));
    }
    if wants(Section::Ssh) {
        r.ssh_keys = Some(ssh_keys());
    }
    r
}

fn var(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
}

/// `http://me:secret@proxy:8080` becomes `http://***@proxy:8080`.
fn hide_login(value: &str) -> String {
    let hide = |one: &str| {
        let (scheme, rest) = one.split_once("://").map_or(("", one), |(s, r)| (s, r));
        // A password may hold an unescaped / or @, so everything up to the last @ goes.
        match rest.rsplit_once('@') {
            Some((_, host)) if scheme.is_empty() => format!("***@{host}"),
            Some((_, host)) => format!("{scheme}://***@{host}"),
            None => one.to_owned(),
        }
    };
    hide(value)
}

fn path_entries(path: &std::ffi::OsStr) -> Vec<PathEntry> {
    const TOOLS: [&str; 13] = ["git", "node", "npm", "python", "python3", "cargo", "rustc", "docker", "java", "go", "code", "vim", "nvim"];
    let mut entries: Vec<PathEntry> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for dir in std::env::split_paths(path) {
        // A stray semicolon means nothing on Windows. Elsewhere it is the current folder.
        if cfg!(windows) && dir.as_os_str().is_empty() {
            continue;
        }
        // Comparing by parts ignores a slash at the end.
        let same = if cfg!(windows) {
            PathBuf::from(dir.to_string_lossy().to_lowercase()).components().collect()
        } else {
            dir.components().collect::<PathBuf>()
        };
        let duplicate_of = seen.iter().position(|s| *s == same).map(|i| i + 1);
        seen.push(same);
        let exists = dir.as_os_str().is_empty() || dir.is_dir();
        let tools = TOOLS.iter().filter(|t| run::find_in(&dir, t).is_some());
        entries.push(PathEntry {
            index: entries.len() + 1,
            path: dir.display().to_string(),
            exists,
            duplicate_of,
            tools: if exists { tools.map(|t| t.to_string()).collect() } else { Vec::new() },
        });
    }
    entries
}

fn is_secret(key: &str, value: &str) -> bool {
    let key = key.to_uppercase();
    let words = ["PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL"];
    let login_in_url = value.split_once("://").is_some_and(|(_, rest)| rest.rsplit_once('@').is_some_and(|(login, _)| login.contains(':')));
    !value.is_empty() && (words.iter().any(|w| key.contains(w)) || login_in_url)
}

/// Looks up to three folders deep.
fn dotenv_files(folder: &Path) -> Vec<Dotenv> {
    let skip = ["node_modules", "target", ".git", "__pycache__", ".venv", "venv"];
    let walk = WalkDir::new(folder).max_depth(3).sort_by_file_name().into_iter();
    let walk = walk.filter_entry(move |e| !(e.file_type().is_dir() && skip.iter().any(|s| e.file_name() == *s)));
    let mut files = Vec::new();
    for entry in walk.flatten().filter(|e| e.file_type().is_file()) {
        let name = entry.file_name().to_string_lossy();
        if name != ".env" && !name.starts_with(".env.") {
            continue;
        }
        let git = git::state(entry.path());
        let read = std::fs::read_to_string(entry.path()).map_err(|e| e.to_string());
        let (pairs, problem) = match read.and_then(|t| convert::parse_dotenv(&t).map_err(|e| e.to_string())) {
            Ok(pairs) => (pairs, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        // Example files are meant to be shared, with made-up values.
        let example = ["example", "sample", "template", "dist"].iter().any(|w| name.contains(w));
        let secret = pairs.iter().filter(|(k, v)| !example && is_secret(k, v));
        files.push(Dotenv {
            path: entry.path().strip_prefix(folder).unwrap_or(entry.path()).display().to_string(),
            key_count: pairs.len(),
            gitignored: git == git::State::Ignored,
            git,
            sensitive_keys: secret.map(|(k, _)| k.clone()).collect(),
            problem,
        });
    }
    files
}

fn git_settings(folder: &Path) -> Vec<Setting> {
    let keys = ["user.name", "user.email", "init.defaultbranch", "core.editor", "core.autocrlf", "commit.gpgsign", "credential.helper"];
    let Some(settings) = git::settings(folder) else { return Vec::new() };
    let setting = |key: &&str| {
        // git writes names in lower case, and the last value wins.
        let value = settings.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let needed = key.starts_with("user.") && value.is_none();
        let warning = needed.then(|| "git needs this before you can commit".to_owned());
        Setting { key: key.to_string(), value, warning }
    };
    keys.iter().map(setting).collect()
}

fn ssh_folder() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(Path::new(&home).join(".ssh"))
}

pub fn ssh_keys() -> Vec<SshKey> {
    ssh_folder().map(|f| ssh_keys_in(&f)).unwrap_or_default()
}

/// Reads the public halves only.
fn ssh_keys_in(folder: &Path) -> Vec<SshKey> {
    let files = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let key = |file: std::fs::DirEntry| {
        let filename = file.file_name().to_string_lossy().into_owned();
        filename.strip_suffix(".pub")?;
        let content = std::fs::read_to_string(file.path()).ok()?;
        let (key_type, bits) = public_key(&content)?;
        let mut warning = match (key_type, bits) {
            ("DSA", _) => Some("OpenSSH no longer accepts DSA keys".to_owned()),
            ("RSA", Some(b)) if b < 3072 => Some(format!("{b} bits is short for RSA; new keys use ed25519 or 3072 and up")),
            _ => None,
        };
        if open_to_others(&file.path().with_extension("")) {
            warning = Some("others can read the private key, so ssh refuses it: chmod 600".into());
        }
        Some(SshKey { filename, key_type: key_type.into(), bits, warning })
    };
    let mut keys: Vec<SshKey> = files.filter_map(key).collect();
    keys.sort_by(|a, b| a.filename.cmp(&b.filename));
    keys
}

#[cfg(unix)]
fn open_to_others(private: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(private).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
fn open_to_others(_: &Path) -> bool {
    false
}

/// Type and size of a line such as `ssh-rsa AAAA... me@here`.
fn public_key(line: &str) -> Option<(&'static str, Option<u32>)> {
    let mut words = line.split_whitespace();
    let name = words.next()?;
    let data = BASE64.decode(words.next()?.as_bytes()).ok()?;
    // The data is a row of fields, each a 4-byte length and that many bytes.
    let mut rest = &data[..];
    let mut field = || {
        let (length, after) = rest.split_first_chunk::<4>()?;
        let (field, after) = after.split_at_checked(u32::from_be_bytes(*length) as usize)?;
        rest = after;
        Some(field)
    };
    if field()? != name.as_bytes() {
        return None;
    }
    let mut number_bits = |nth: usize| {
        let number = (0..nth).filter_map(|_| field()).last()?;
        let number = &number[number.iter().position(|b| *b != 0)?..];
        Some(number.len() as u32 * 8 - number[0].leading_zeros())
    };
    Some(match name {
        "ssh-rsa" => ("RSA", number_bits(2)), // after the exponent
        "ssh-dss" => ("DSA", number_bits(1)),
        "ssh-ed25519" => ("ED25519", Some(256)),
        "sk-ssh-ed25519@openssh.com" => ("ED25519 security key", Some(256)),
        "ecdsa-sha2-nistp256" => ("ECDSA", Some(256)),
        "ecdsa-sha2-nistp384" => ("ECDSA", Some(384)),
        "ecdsa-sha2-nistp521" => ("ECDSA", Some(521)),
        "sk-ecdsa-sha2-nistp256@openssh.com" => ("ECDSA security key", Some(256)),
        _ => return None,
    })
}

pub fn report(r: &Report) -> Text {
    let mut t = Text::new("Environment");
    let unset = |v: Option<&str>| match v {
        Some(v) => (Tone::Plain, v.to_owned()),
        None => (Tone::Dim, "not set".to_owned()),
    };
    if let Some(entries) = &r.path_entries {
        t.heading("PATH");
        for e in entries {
            let shown = if e.path.is_empty() { "(empty: the current folder)" } else { &e.path };
            let remark = match e.duplicate_of {
                _ if !e.exists => (Tone::Warn, "does not exist".to_owned()),
                Some(first) => (Tone::Warn, format!("same as {first}")),
                None => (Tone::Good, e.tools.join(", ")),
            };
            t.push(vec![(Tone::Dim, format!("  {:>3}  ", e.index)), (Tone::Plain, format!("{shown}  ")), remark]);
        }
    }
    if let Some(vars) = &r.dev_vars {
        t.heading("Developer variables");
        for (name, value) in vars {
            t.push(vec![(Tone::Plain, pad(&format!("  {name}"), 22)), unset(value.as_deref())]);
        }
    }
    if let Some(vars) = &r.proxy_vars {
        t.heading("Proxy");
        if vars.is_empty() {
            t.note(Tone::Dim, "none");
        }
        for (name, value) in vars {
            t.line([(Tone::Plain, pad(&format!("  {name}"), 22)), (Tone::Plain, value.clone())]);
        }
    }
    if let Some(ci) = &r.ci_detected {
        t.heading("Build server");
        t.note(Tone::Dim, ci.as_deref().unwrap_or("no, this is an ordinary computer"));
    }
    if let Some(files) = &r.dotenv_files {
        t.heading(".env files here");
        if files.is_empty() {
            t.note(Tone::Dim, "none");
        }
        for f in files {
            let mut line = vec![(Tone::Plain, format!("  {}", f.path)), (Tone::Dim, format!("  {} keys  ", f.key_count))];
            line.push(match f.git {
                git::State::Tracked if f.at_risk() => (Tone::Bad, "in the git repository, with secrets".into()),
                git::State::NotIgnored if f.at_risk() => (Tone::Warn, "has secrets and is not ignored by git".into()),
                git::State::Tracked => (Tone::Dim, "in the git repository".into()),
                git::State::NotIgnored => (Tone::Dim, "not ignored by git".into()),
                git::State::Ignored => (Tone::Good, "ignored by git".into()),
                git::State::NoRepository => (Tone::Dim, "not in a git repository".into()),
                git::State::Unknown => (Tone::Warn, "git refused to answer: try git status there".into()),
            });
            t.push(line);
            if !f.sensitive_keys.is_empty() {
                t.note(Tone::Dim, &format!("  secrets: {}", f.sensitive_keys.join(", ")));
            }
            if let Some(problem) = &f.problem {
                t.note(Tone::Warn, &format!("  {problem}"));
            }
        }
    }
    if let Some(settings) = &r.git_config {
        t.heading("git settings in this folder");
        if settings.is_empty() {
            t.note(Tone::Dim, "git is not installed");
        }
        for s in settings {
            let mut line = vec![(Tone::Plain, pad(&format!("  {}", s.key), 22)), unset(s.value.as_deref())];
            line.extend(s.warning.iter().map(|w| (Tone::Warn, format!("  {w}"))));
            t.push(line);
        }
    }
    if let Some(keys) = &r.ssh_keys {
        t.heading("SSH keys");
        if keys.is_empty() {
            t.note(Tone::Dim, "none in ~/.ssh");
        }
        for k in keys {
            let bits = k.bits.map(|b| format!(" {b}")).unwrap_or_default();
            let mut line = vec![(Tone::Plain, pad(&format!("  {}", k.filename), 28)), (Tone::Dim, format!("{}{bits}", k.key_type))];
            line.extend(k.warning.iter().map(|w| (Tone::Warn, format!("  {w}"))));
            t.push(line);
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn proxy_passwords_are_hidden() {
        for (value, shown) in [
            ("http://me:s3cret@proxy.example:8080", "http://***@proxy.example:8080"),
            ("me:s3cret@proxy:8080", "***@proxy:8080"),
            ("http://me:p@ss/w@proxy:1", "http://***@proxy:1"),
            ("http://proxy:8080/", "http://proxy:8080/"),
            ("localhost,.example.com", "localhost,.example.com"),
        ] {
            assert_eq!(hide_login(value), shown);
        }
    }

    #[test]
    fn path_problems() {
        let tmp = tempfile::tempdir().unwrap();
        let here = tmp.path().to_path_buf();
        let slash = PathBuf::from(format!("{}{}", here.display(), std::path::MAIN_SEPARATOR));
        let path = std::env::join_paths([here.clone(), here.join("gone"), slash]).unwrap();
        let entries = path_entries(&path);
        assert_eq!(entries.len(), 3);
        assert!(entries[0].exists && entries[0].duplicate_of.is_none());
        assert!(!entries[1].exists);
        assert_eq!(entries[2].duplicate_of, Some(1));
    }

    #[test]
    fn dotenv_files_and_git() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        git::test_repo(dir);
        fs::write(dir.join(".env"), "DB_PASSWORD=hunter2\nAUTHOR=me\nURL=pg://u:p@h/db\nTOKEN=\n").unwrap();
        fs::write(dir.join(".env.example"), "DB_PASSWORD=change-me\n").unwrap();
        fs::create_dir(dir.join("node_modules")).unwrap();
        fs::write(dir.join("node_modules/.env"), "A=1").unwrap();
        let files = dotenv_files(dir);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].sensitive_keys, ["DB_PASSWORD", "URL"]);
        assert!(files[0].at_risk() && !files[1].at_risk());
        let shown = report(&Report { dotenv_files: Some(files), ..Report::default() }).plain();
        assert!(shown.contains("has secrets and is not ignored"), "{shown}");
        assert!(!shown.contains("hunter2"));
        // The repository is found from a folder inside it too.
        fs::create_dir(dir.join("inner")).unwrap();
        fs::write(dir.join("inner/.env"), "A=1").unwrap();
        assert_eq!(dotenv_files(&dir.join("inner"))[0].git, git::State::NotIgnored);
        fs::write(dir.join(".gitignore"), ".env\n").unwrap();
        assert!(!dotenv_files(dir)[0].at_risk());
    }

    #[test]
    fn key_types_and_sizes() {
        let wire = |fields: &[&[u8]]| {
            let mut data = Vec::new();
            for f in fields {
                data.extend((f.len() as u32).to_be_bytes());
                data.extend(*f);
            }
            BASE64.encode(&data)
        };
        for bits in [1024usize, 2048, 3072, 4096] {
            // A leading zero byte, then a number whose top bit is set.
            let mut n = vec![0xff; bits / 8 + 1];
            n[0] = 0;
            let line = format!("ssh-rsa {} me", wire(&[b"ssh-rsa", &[1, 0, 1], &n]));
            assert_eq!(public_key(&line), Some(("RSA", Some(bits as u32))));
        }
        let ed = format!("ssh-ed25519 {}", wire(&[b"ssh-ed25519", &[7; 32]]));
        assert_eq!(public_key(&ed), Some(("ED25519", Some(256))));
        for bad in ["", "ssh-rsa", "ssh-rsa !!!", "ssh-rsa AAAA", "hello world"] {
            assert_eq!(public_key(bad), None, "{bad}");
        }
        let liar = format!("ssh-rsa {}", wire(&[b"ssh-ed25519", &[7; 32]]));
        assert_eq!(public_key(&liar), None);
    }

    #[test]
    fn only_the_section_asked_for() {
        let r = collect(Some(Section::Ci), Path::new("."));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json.as_object().unwrap().keys().collect::<Vec<_>>(), ["ci_detected"]);
    }
}
