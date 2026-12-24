//! Finds folders that a build tool made and can make again, and deletes the ones you pick.
//!
//! A name such as `build` or `target` proves nothing, so a folder is only offered when the
//! files in it or next to it show which tool made it. Everything else is left alone.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use walkdir::WalkDir;

use crate::git;
use crate::text::{self, Text, Tone, pad};

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub path: String,
    pub size_bytes: u64,
    pub size_human: String,
    pub artifact_type: String,
    /// What shows that it can be made again.
    pub proof: String,
    #[serde(skip)]
    real: PathBuf,
}

/// A folder with a familiar name that is not offered.
#[derive(Debug, Clone, Serialize)]
pub struct Kept {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Found {
    pub entries: Vec<Entry>,
    pub total_bytes: u64,
    pub total_human: String,
    pub count: usize,
    /// Proven leftovers below the smallest size asked for.
    pub smaller: usize,
    pub kept: Vec<Kept>,
    pub unreadable: Vec<String>,
}

/// `500K`, `1.5G`, `100MB` or a number of bytes.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let upper = s.trim().to_ascii_uppercase();
    let short = upper.strip_suffix("IB").or(upper.strip_suffix('B')).unwrap_or(&upper);
    let (number, unit) = match short.chars().last() {
        Some('K') => (&short[..short.len() - 1], 1u64 << 10),
        Some('M') => (&short[..short.len() - 1], 1 << 20),
        Some('G') => (&short[..short.len() - 1], 1 << 30),
        _ => (short, 1),
    };
    let plain = !number.is_empty() && number.chars().all(|c| c.is_ascii_digit() || c == '.');
    match number.parse::<f64>() {
        Ok(n) if plain => Ok((n * unit as f64) as u64),
        _ => Err("use a size such as 500K, 100M or 2G".into()),
    }
}

const NAMES: [&str; 12] =
    ["node_modules", "target", "__pycache__", ".gradle", ".next", ".nuxt", "venv", ".venv", "build", "dist", ".tox", ".cache"];

/// These hold other people's packages, so there is nothing to look for inside.
const NEVER_ENTER: [&str; 4] = ["node_modules", "__pycache__", "venv", ".venv"];

struct Proof {
    kind: &'static str,
    why: String,
}

fn any(folder: &Path, names: &[&'static str]) -> Option<&'static str> {
    names.iter().copied().find(|n| folder.join(n).is_file())
}

/// Decides whether `path` is a leftover that its tool can make again.
/// `Err` says why it is left alone.
fn prove(path: &Path) -> Result<Proof, String> {
    let (proof, must_be_ignored) = made_by(path)?;
    git_agrees(path, must_be_ignored)?;
    Ok(proof)
}

fn git_agrees(path: &Path, must_be_ignored: bool) -> Result<(), String> {
    match git::state(path) {
        git::State::Tracked => Err("files in it are part of the git repository".into()),
        git::State::Unknown => Err("git refused to answer about it: try git status there".into()),
        git::State::NotIgnored | git::State::NoRepository if must_be_ignored => Err("may be your own work: git does not ignore it".into()),
        _ => Ok(()),
    }
}

/// Which tool made it, and whether git must ignore it as well before that counts.
fn made_by(path: &Path) -> Result<(Proof, bool), String> {
    const GRADLE: &[&str] = &["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"];
    let not_dir = fs::symlink_metadata(path).map_or(true, |m| !m.is_dir());
    let (Some(parent), Some(name), false) = (path.parent(), path.file_name().and_then(|n| n.to_str()), not_dir) else {
        return Err("not a plain folder".to_owned());
    };
    let beside = |names: &[&'static str], or: &str| any(parent, names).ok_or_else(|| format!("no {or} next to it"));
    let proof = |kind, why: String| Ok::<_, String>(Proof { kind, why });
    let mut must_be_ignored = false;

    let found = match name {
        "node_modules" => {
            beside(&["package.json"], "package.json")?;
            // Without a lock file the same versions cannot be installed again. This also
            // leaves alone the node_modules inside installed programs.
            let locks = &["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];
            let lock = project_folders(parent).find_map(|d| any(d, locks));
            let lock = lock.ok_or("no lock file, so the same versions may not come back")?;
            proof("Node.js", format!("package.json and {lock}"))
        }
        "target" => {
            if any(parent, &["pom.xml"]).is_some() && ["classes", "maven-status"].iter().any(|d| path.join(d).is_dir()) {
                proof("Maven", "pom.xml next to it".into())
            } else {
                beside(&["Cargo.toml"], "Cargo.toml or pom.xml")?;
                any(path, &["CACHEDIR.TAG", ".rustc_info.json"]).ok_or("Cargo's own marker file is not in it")?;
                proof("Rust", "Cargo.toml next to it".into())
            }
        }
        "__pycache__" => {
            let entries = fs::read_dir(path).map_err(|e| e.to_string())?;
            let mut files = 0;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let compiled = name.ends_with(".pyc") || name.contains(".pyc.");
                if !compiled || !entry.file_type().is_ok_and(|t| t.is_file()) {
                    return Err("holds more than compiled Python files".into());
                }
                files += 1;
            }
            if files == 0 {
                return Err("empty".into());
            }
            proof("Python", "only compiled .pyc files".into())
        }
        "venv" | ".venv" => {
            any(path, &["pyvenv.cfg"]).ok_or("no pyvenv.cfg in it")?;
            let list = beside(
                &["uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "requirements.txt", "pyproject.toml", "setup.py", "Pipfile"],
                "list of its packages",
            )?;
            proof("Python venv", format!("pyvenv.cfg, and {list} next to it"))
        }
        ".tox" => {
            let file = beside(&["tox.ini", "tox.toml", "pyproject.toml", "setup.cfg"], "tox.ini")?;
            proof("tox", format!("{file} next to it"))
        }
        ".gradle" => {
            let file = beside(GRADLE, "Gradle build file")?;
            proof("Gradle", format!("{file} next to it"))
        }
        ".next" => {
            beside(&["package.json"], "package.json")?;
            any(path, &["BUILD_ID", "build-manifest.json", "trace"]).ok_or("not made by Next.js")?;
            proof("Next.js", "package.json next to it".into())
        }
        ".nuxt" => {
            beside(&["package.json"], "package.json")?;
            any(path, &["nuxt.d.ts", "tsconfig.json"]).ok_or("not made by Nuxt")?;
            proof("Nuxt", "package.json next to it".into())
        }
        "build" if path.join("CMakeCache.txt").is_file() => {
            beside(&["CMakeLists.txt"], "CMakeLists.txt")?;
            proof("CMake", "CMakeCache.txt in it".into())
        }
        "build" | "dist" => {
            // People also keep their own work in folders with these names.
            must_be_ignored = true;
            let files = [GRADLE, &["package.json", "pyproject.toml", "setup.py"]].concat();
            let file = beside(&files, "build file")?;
            proof("Build output", format!("{file} next to it, and git ignores it"))
        }
        _ => Err("nothing shows what made it".into()),
    }?;

    Ok((found, must_be_ignored))
}

/// The folder and those above it, up to the top of the repository.
fn project_folders(from: &Path) -> impl Iterator<Item = &Path> {
    let mut done = false;
    from.ancestors().take(8).take_while(move |d| {
        let go = !done;
        done = d.join(".git").symlink_metadata().is_ok();
        go
    })
}

/// Size of the files in a folder, or why it must stay.
fn measure(path: &Path) -> Result<u64, String> {
    let mut bytes = 0;
    for entry in WalkDir::new(path) {
        let entry = entry.map_err(|_| "part of it cannot be read")?;
        if entry.file_name() == ".git" {
            return Err("holds a git repository".into());
        }
        if entry.file_type().is_file() {
            bytes += entry.metadata().map_err(|_| "part of it cannot be read")?.len();
        }
    }
    Ok(bytes)
}

pub fn scan(root: &Path, min_bytes: u64) -> Result<Found> {
    let root = std::path::absolute(root).context("cannot use this path")?;
    let meta = fs::metadata(&root).with_context(|| format!("cannot open {}", root.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a folder", root.display());
    }
    let mut found = Found::default();
    let mut walk = WalkDir::new(&root).same_file_system(true).sort_by_file_name().into_iter();
    while let Some(entry) = walk.next() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let path = e.path().unwrap_or(&root).display().to_string();
                found.unreadable.push(path);
                continue;
            }
        };
        if !entry.file_type().is_dir() || entry.depth() == 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !NAMES.contains(&name.as_ref()) {
            if name.starts_with('.') {
                walk.skip_current_dir();
            }
            continue;
        }
        let path = entry.path();
        let made = made_by(path);
        // An unproven `build` may be an ordinary folder with projects in it.
        if made.is_ok() || NEVER_ENTER.contains(&name.as_ref()) || name.starts_with('.') {
            walk.skip_current_dir();
        }
        let result = made.and_then(|(proof, must_be_ignored)| {
            git_agrees(path, must_be_ignored)?;
            Ok((proof, measure(path)?))
        });
        match result {
            Ok((_, bytes)) if bytes < min_bytes => found.smaller += 1,
            Ok((proof, bytes)) => found.entries.push(Entry {
                path: path.display().to_string(),
                size_bytes: bytes,
                size_human: text::size(bytes),
                artifact_type: proof.kind.into(),
                proof: proof.why,
                real: path.to_owned(),
            }),
            Err(reason) => found.kept.push(Kept { path: path.display().to_string(), reason }),
        }
    }
    found.entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then(a.path.cmp(&b.path)));
    found.count = found.entries.len();
    found.total_bytes = found.entries.iter().map(|e| e.size_bytes).sum();
    found.total_human = text::size(found.total_bytes);
    Ok(found)
}

pub fn report(found: &Found) -> Text {
    let mut t = Text::new("Build leftovers");
    if found.entries.is_empty() {
        t.note(Tone::Good, "Nothing to clean up.");
    }
    for (i, e) in found.entries.iter().enumerate() {
        t.line([
            (Tone::Dim, format!("{:>3}  ", i + 1)),
            (Tone::Strong, format!("{:>9}  ", e.size_human)),
            (Tone::Accent, pad(&e.artifact_type, 13)),
            (Tone::Plain, e.path.clone()),
        ]);
        t.line([(Tone::Dim, format!("{:29}{}", "", e.proof))]);
    }
    if !found.entries.is_empty() {
        t.blank();
        let folders = text::count(found.count, "folder", "folders");
        t.note(Tone::Strong, &format!("{} in {folders}", found.total_human));
    }
    if found.smaller > 0 {
        let many = text::count(found.smaller, "smaller one is", "smaller ones are");
        t.note(Tone::Dim, &format!("{many} not listed (see --min-size)."));
    }
    if !found.kept.is_empty() {
        t.heading("Left alone");
        for k in found.kept.iter().take(20) {
            t.line([(Tone::Plain, format!("  {}", k.path)), (Tone::Dim, format!("  {}", k.reason))]);
        }
        if found.kept.len() > 20 {
            t.note(Tone::Dim, &format!("and {} more (--json lists all)", found.kept.len() - 20));
        }
    }
    if !found.unreadable.is_empty() {
        t.heading("Could not look in");
        for path in found.unreadable.iter().take(10) {
            t.note(Tone::Warn, path);
        }
        if found.unreadable.len() > 10 {
            let more = found.unreadable.len() - 10;
            t.note(Tone::Dim, &format!("and {more} more (--json lists all)"));
        }
    }
    t
}

/// Reads an answer such as `1,3` or `all`. Anything unclear is an error, so that a typing
/// mistake never deletes something.
pub fn choose(answer: &str, count: usize) -> Result<Vec<usize>, String> {
    let answer = answer.trim().to_lowercase();
    match answer.as_str() {
        "" | "n" | "no" | "none" => return Ok(Vec::new()),
        "all" | "y" | "yes" => return Ok((0..count).collect()),
        _ => {}
    }
    let mut picked = Vec::new();
    for part in answer.split(',') {
        match part.trim().parse::<usize>() {
            Ok(n) if (1..=count).contains(&n) => picked.push(n - 1),
            _ => return Err(format!("'{}' is not a number from the list", part.trim())),
        }
    }
    picked.sort_unstable();
    picked.dedup();
    Ok(picked)
}

/// Deletes one listed folder, after checking once more that it is what the list said.
pub fn delete(entry: &Entry) -> Result<()> {
    let proof = prove(&entry.real).and_then(|p| measure(&entry.real).map(|_| p));
    match proof {
        Ok(p) if p.kind == entry.artifact_type => {}
        Ok(_) => bail!("it changed since it was listed"),
        Err(reason) => bail!("it changed since it was listed: {reason}"),
    }
    // Links inside are removed, not followed.
    fs::remove_dir_all(&entry.real)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lab(tempfile::TempDir);

    impl Lab {
        fn new() -> Self {
            Self(tempfile::tempdir().unwrap())
        }

        fn file(&self, path: &str) -> &Self {
            let path = self.0.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "0123456789").unwrap();
            self
        }

        fn scan(&self) -> Found {
            scan(self.0.path(), 0).unwrap()
        }

        fn names(&self) -> Vec<String> {
            let cut = self.0.path().display().to_string().len() + 1;
            let mut names: Vec<String> = self.scan().entries.iter().map(|e| e.path[cut..].replace('\\', "/")).collect();
            names.sort();
            names
        }
    }

    #[test]
    fn a_name_alone_is_never_enough() {
        let lab = Lab::new();
        for name in NAMES {
            lab.file(&format!("photos/{name}/holiday.jpg"));
        }
        let found = lab.scan();
        assert!(found.entries.is_empty(), "{:?}", found.entries);
        assert_eq!(found.kept.len(), NAMES.len());
    }

    #[test]
    fn a_build_file_next_to_your_own_folder_is_not_enough() {
        let lab = Lab::new();
        lab.file("a/Cargo.toml").file("a/target/notes.txt");
        lab.file("b/package.json").file("b/node_modules/x/index.js");
        lab.file("c/package.json").file("c/dist/handmade.html").file("c/build/tool.sh");
        lab.file("d/venv/pyvenv.cfg");
        lab.file("e/requirements.txt").file("e/venv/my.py");
        lab.file("f/__pycache__/m.cpython-312.pyc").file("f/__pycache__/keep.py");
        assert!(lab.names().is_empty(), "{:?}", lab.names());
    }

    #[test]
    fn offers_what_a_tool_made() {
        let lab = Lab::new();
        lab.file("rust/Cargo.toml").file("rust/target/CACHEDIR.TAG").file("rust/target/debug/x");
        lab.file("java/pom.xml").file("java/target/classes/A.class");
        lab.file("web/package-lock.json").file("web/packages/a/package.json");
        lab.file("web/packages/a/node_modules/b/package.json");
        lab.file("web/packages/a/node_modules/b/node_modules/c/index.js");
        lab.file("web/packages/a/.next/BUILD_ID");
        lab.file("py/requirements.txt").file("py/.venv/pyvenv.cfg");
        lab.file("py/app/__pycache__/m.cpython-312.pyc");
        lab.file("cpp/CMakeLists.txt").file("cpp/build/CMakeCache.txt");
        assert_eq!(
            lab.names(),
            [
                "cpp/build",
                "java/target",
                "py/.venv",
                "py/app/__pycache__",
                "rust/target",
                "web/packages/a/.next",
                "web/packages/a/node_modules",
            ]
        );
        let found = lab.scan();
        // The nested node_modules is part of the outer one: 2 files, counted once.
        let node = found.entries.iter().find(|e| e.artifact_type == "Node.js").unwrap();
        assert_eq!(node.size_bytes, 20);
        assert_eq!(found.total_bytes, found.entries.iter().map(|e| e.size_bytes).sum::<u64>());
        assert!(found.kept.is_empty());
    }

    #[test]
    fn git_decides_about_build_and_dist() {
        let lab = Lab::new();
        lab.file("package.json").file("dist/app.js").file("build/app.js");
        git::test_repo(lab.0.path());
        assert!(lab.names().is_empty());
        fs::write(lab.0.path().join(".gitignore"), "/dist\n/build\n").unwrap();
        assert_eq!(lab.names(), ["build", "dist"]);
        // One file of it was added on purpose: the folder is no longer disposable.
        git::test_add(lab.0.path(), "build/app.js");
        assert_eq!(lab.names(), ["dist"]);
    }

    #[test]
    fn keeps_a_folder_with_a_repository_in_it() {
        let lab = Lab::new();
        lab.file("requirements.txt").file("venv/pyvenv.cfg").file("venv/src/mine/.git/HEAD");
        assert!(lab.names().is_empty());
        assert_eq!(lab.scan().kept[0].reason, "holds a git repository");
    }

    #[test]
    fn looks_inside_ordinary_folders_with_a_familiar_name() {
        let lab = Lab::new();
        lab.file("build/app/Cargo.toml").file("build/app/target/CACHEDIR.TAG");
        assert_eq!(lab.names(), ["build/app/target"]);
    }

    #[test]
    fn deletes_only_the_folder() {
        let lab = Lab::new();
        lab.file("Cargo.toml").file("src/main.rs").file("target/CACHEDIR.TAG").file("target/a/b");
        let found = lab.scan();
        delete(&found.entries[0]).unwrap();
        assert!(!lab.0.path().join("target").exists());
        assert!(lab.0.path().join("src/main.rs").exists());
        assert!(lab.0.path().join("Cargo.toml").exists());
    }

    #[test]
    fn checks_again_before_deleting() {
        let lab = Lab::new();
        lab.file("Cargo.toml").file("target/CACHEDIR.TAG");
        let found = lab.scan();
        fs::remove_file(lab.0.path().join("target/CACHEDIR.TAG")).unwrap();
        lab.file("target/letters.txt");
        assert!(delete(&found.entries[0]).is_err());
        assert!(lab.0.path().join("target/letters.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let lab = Lab::new();
        lab.file("precious/letter.txt").file("p/Cargo.toml").file("p/target/CACHEDIR.TAG");
        lab.file("q/Cargo.toml");
        let precious = lab.0.path().join("precious");
        std::os::unix::fs::symlink(&precious, lab.0.path().join("p/target/link")).unwrap();
        std::os::unix::fs::symlink(lab.0.path().join("p/target"), lab.0.path().join("q/target")).unwrap();
        let found = lab.scan();
        assert_eq!(lab.names(), ["p/target"]);
        delete(&found.entries[0]).unwrap();
        assert!(precious.join("letter.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_locked_folder_does_not_stop_the_search() {
        use std::os::unix::fs::PermissionsExt;
        let lab = Lab::new();
        lab.file("a/x").file("b/Cargo.toml").file("b/target/CACHEDIR.TAG");
        let locked = lab.0.path().join("a");
        let mode = |m| fs::set_permissions(&locked, fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        let readable_anyway = fs::read_dir(&locked).is_ok(); // when run as root
        let found = lab.scan();
        mode(0o755);
        assert_eq!(found.entries.len(), 1);
        assert_eq!(found.unreadable.len(), usize::from(!readable_anyway));
    }

    #[test]
    fn sizes() {
        for (s, n) in [("0", 0), ("500K", 512_000), ("1.5g", 1_610_612_736), ("10 MB", 0), ("7b", 7)] {
            match parse_size(s) {
                Ok(got) => assert_eq!(got, n, "{s}"),
                Err(_) => assert_eq!(s, "10 MB"),
            }
        }
        for bad in ["", "abc", "-1M", "M", "1e9", "inf", "NaN", "1T"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn answers() {
        assert_eq!(choose("", 3), Ok(vec![]));
        assert_eq!(choose("all", 3), Ok(vec![0, 1, 2]));
        assert_eq!(choose(" 3, 1,3", 3), Ok(vec![0, 2]));
        for typo in ["1,4", "0", "1-3", "1,,2", "yess", "1 2"] {
            assert!(choose(typo, 3).is_err(), "{typo}");
        }
    }
}
