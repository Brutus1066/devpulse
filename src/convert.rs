//! Converts config files between JSON, YAML, TOML and `.env`.
//!
//! Values that the target format cannot hold are an error that names the place, never a
//! silent change. Comments are not kept: none of the parsers hand them on.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    #[value(alias = "yml")]
    Yaml,
    Toml,
    #[value(alias = "dotenv", alias = ".env")]
    Env,
}

impl Format {
    pub fn of_file(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_lowercase();
        if name == ".env" || name.starts_with(".env.") {
            return Some(Self::Env);
        }
        match name.rsplit_once('.')?.1 {
            "json" => Some(Self::Json),
            "yaml" | "yml" => Some(Self::Yaml),
            "toml" => Some(Self::Toml),
            "env" => Some(Self::Env),
            _ => None,
        }
    }
}

/// A value from any of the formats. Tables keep their order.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Null,
    Bool(bool),
    Int(i64),
    /// Only for numbers too large for `Int`.
    Big(u64),
    Float(f64),
    Text(String),
    List(Vec<Node>),
    Table(Vec<(String, Node)>),
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Node;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Node, E> {
                Ok(Node::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Node, E> {
                Ok(Node::Int(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Node, E> {
                Ok(i64::try_from(v).map_or(Node::Big(v), Node::Int))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Node, E> {
                // A whole number this large was rounded while reading.
                if v.is_finite() && v.fract() == 0.0 && v.abs() >= 1.8e19 && v.abs() < 1e40 {
                    return Err(E::custom("a number is too large to keep exactly; quote it"));
                }
                Ok(Node::Float(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<Node, E> {
                Ok(Node::Text(v.to_owned()))
            }
            fn visit_unit<E>(self) -> Result<Node, E> {
                Ok(Node::Null)
            }
            fn visit_none<E>(self) -> Result<Node, E> {
                Ok(Node::Null)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Node, D::Error> {
                Node::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
                let mut list = Vec::new();
                while let Some(v) = seq.next_element()? {
                    list.push(v);
                }
                Ok(Node::List(list))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
                let mut table = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some((k, v)) = map.next_entry::<String, Node>()? {
                    if !seen.insert(k.clone()) {
                        return Err(A::Error::custom(format!("the key {k:?} is there twice")));
                    }
                    table.push((k, v));
                }
                Ok(Node::Table(table))
            }
        }
        d.deserialize_any(V)
    }
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Node::Null => s.serialize_unit(),
            Node::Bool(v) => s.serialize_bool(*v),
            Node::Int(v) => s.serialize_i64(*v),
            Node::Big(v) => s.serialize_u64(*v),
            Node::Float(v) => s.serialize_f64(*v),
            Node::Text(v) => s.serialize_str(v),
            Node::List(v) => s.collect_seq(v),
            Node::Table(v) => {
                let mut map = s.serialize_map(Some(v.len()))?;
                for (k, v) in v {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

pub fn parse(content: &str, format: Format) -> Result<Node> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    Ok(match format {
        Format::Json => serde_json::from_str(content)?,
        Format::Yaml => serde_saphyr::from_str(content).map_err(|e| {
            // Its long form quotes the lines around the mistake, which may hold secrets.
            let e = e.to_string();
            let first = e.lines().next().unwrap_or("not valid YAML");
            anyhow::anyhow!("{}", first.strip_prefix("error: ").unwrap_or(first))
        })?,
        Format::Toml => {
            let table = content.parse::<toml::Table>().map_err(|e| {
                let line = e.span().map(|s| content[..s.start].matches('\n').count() + 1);
                let at = line.map(|l| format!(" (line {l})")).unwrap_or_default();
                anyhow::anyhow!("{}{at}", e.message())
            })?;
            from_toml(toml::Value::Table(table))
        }
        Format::Env => nest(parse_dotenv(content)?)?,
    })
}

fn from_toml(value: toml::Value) -> Node {
    use toml::Value as T;
    match value {
        T::String(v) => Node::Text(v),
        T::Integer(v) => Node::Int(v),
        T::Float(v) => Node::Float(v),
        T::Boolean(v) => Node::Bool(v),
        // The other formats have no dates of their own, so they become text.
        T::Datetime(v) => Node::Text(v.to_string()),
        T::Array(v) => Node::List(v.into_iter().map(from_toml).collect()),
        T::Table(v) => Node::Table(v.into_iter().map(|(k, v)| (k, from_toml(v))).collect()),
    }
}

fn join(at: &str, key: &str) -> String {
    if at.is_empty() { key.to_owned() } else { format!("{at}.{key}") }
}

fn to_toml(node: &Node, at: &str) -> Result<toml::Value> {
    use toml::Value as T;
    Ok(match node {
        Node::Null => bail!("{at} is null, which TOML does not have"),
        Node::Big(_) => bail!("{at} is too large a number for TOML"),
        Node::Bool(v) => T::Boolean(*v),
        Node::Int(v) => T::Integer(*v),
        Node::Float(v) => T::Float(*v),
        Node::Text(v) => T::String(v.clone()),
        Node::List(v) => {
            let items = v.iter().enumerate();
            T::Array(items.map(|(i, v)| to_toml(v, &join(at, &i.to_string()))).collect::<Result<_>>()?)
        }
        Node::Table(v) => {
            let entries = v.iter().map(|(k, v)| Ok((k.clone(), to_toml(v, &join(at, k))?)));
            T::Table(entries.collect::<Result<_>>()?)
        }
    })
}

/// JSON has no infinity or not-a-number, and would silently get `null`.
fn check_json(node: &Node, at: &str) -> Result<()> {
    match node {
        Node::Float(v) if !v.is_finite() => bail!("{at} is {v}, which JSON does not have"),
        Node::List(v) => v.iter().enumerate().try_for_each(|(i, v)| check_json(v, &join(at, &i.to_string()))),
        Node::Table(v) => v.iter().try_for_each(|(k, v)| check_json(v, &join(at, k))),
        _ => Ok(()),
    }
}

/// The result always ends with a line break.
pub fn render(node: &Node, format: Format) -> Result<String> {
    let mut out = match format {
        Format::Json => {
            check_json(node, "")?;
            serde_json::to_string_pretty(node)?
        }
        Format::Yaml => serde_saphyr::to_string(node)?,
        Format::Toml => match to_toml(node, "")? {
            toml::Value::Table(table) => toml::to_string_pretty(&table)?,
            _ => bail!("TOML needs names at the top level, and this is a list or a single value"),
        },
        Format::Env => {
            let Node::Table(_) = node else { bail!(".env needs names at the top level, and this is a list or a single value") };
            let mut pairs = Vec::new();
            flatten(node, "", &mut pairs)?;
            let mut seen = BTreeSet::new();
            if let Some((key, _)) = pairs.iter().find(|(k, _)| !seen.insert(k)) {
                bail!("two values would both be called {key}");
            }
            pairs.iter().map(|(k, v)| format!("{k}={}\n", quote(v))).collect()
        }
    };
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn flatten(node: &Node, at: &str, pairs: &mut Vec<(String, String)>) -> Result<()> {
    let value = match node {
        Node::Table(v) if !v.is_empty() || at.is_empty() => {
            return v.iter().try_for_each(|(k, v)| {
                if !is_key(k) {
                    bail!("{:?} cannot be a name in a .env file", join(at, k));
                }
                flatten(v, &join(at, k), pairs)
            });
        }
        Node::List(v) if !v.is_empty() => {
            let mut items = v.iter().enumerate();
            return items.try_for_each(|(i, v)| flatten(v, &join(at, &i.to_string()), pairs));
        }
        Node::Table(_) | Node::List(_) => bail!("{at} is empty, which .env cannot show"),
        Node::Null => String::new(),
        Node::Bool(v) => v.to_string(),
        Node::Int(v) => v.to_string(),
        Node::Big(v) => v.to_string(),
        Node::Float(v) => v.to_string(),
        Node::Text(v) => v.clone(),
    };
    pairs.push((at.to_owned(), value));
    Ok(())
}

fn is_key(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
}

/// Quotes a value when it needs it. Single quotes are taken literally by every reader;
/// double quotes are only used for what single quotes cannot hold.
fn quote(v: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "_-.,:/@%+=?&~^*!()[]{}<>|;".contains(c);
    if v.chars().all(plain) {
        return v.to_owned();
    }
    if !v.contains(['\'', '\n', '\r']) {
        return format!("'{v}'");
    }
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '"' | '\\' | '$' => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out + "\""
}

/// Reads a `.env` file. Mistakes are named by line number only: the line may be a secret.
pub fn parse_dotenv(content: &str) -> Result<Vec<(String, String)>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let content = content.strip_prefix('\u{feff}').unwrap_or(content).replace("\r\n", "\n");
    let mut rest = content.as_str();
    while !rest.is_empty() {
        let number = content[..content.len() - rest.len()].matches('\n').count() + 1;
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rest = after;
            continue;
        }
        let (key, _) = line.split_once('=').with_context(|| format!("line {number}: no = sign"))?;
        let value = rest[key.len() + 1..].trim_start_matches([' ', '\t']);
        let key = key.trim();
        let key = key.strip_prefix("export ").unwrap_or(key).trim();
        if !is_key(key) {
            bail!("line {number}: the name before = is not valid");
        }
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let (text, after) = quoted(&value[1..], q).with_context(|| format!("line {number}: the quote is never closed"))?;
                let (end, next) = after.split_once('\n').unwrap_or((after, ""));
                if !(end.trim().is_empty() || end.trim_start().starts_with('#')) {
                    bail!("line {number}: something follows the closing quote");
                }
                rest = next;
                text
            }
            _ => {
                let value = value.split('\n').next().unwrap_or("");
                rest = after;
                let end = match value.find(" #").or(value.find("\t#")) {
                    _ if value.starts_with('#') => 0,
                    Some(i) => i,
                    None => value.len(),
                };
                value[..end].trim_end().to_owned()
            }
        };
        match pairs.iter_mut().find(|(k, _)| k == key) {
            Some(_) => bail!("line {number}: {key} is there twice"),
            None => pairs.push((key.to_owned(), value)),
        }
    }
    Ok(pairs)
}

/// Text up to the closing quote, and what comes after it.
fn quoted(s: &str, quote: char) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == quote => return Some((out, &s[i + 1..])),
            '\\' if quote == '"' => match chars.next()?.1 {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                c @ ('"' | '\\' | '$') => out.push(c),
                c => out.extend(['\\', c]),
            },
            c => out.push(c),
        }
    }
    None
}

/// `database.host` becomes `host` inside `database`.
fn nest(pairs: Vec<(String, String)>) -> Result<Node> {
    let mut root = Vec::new();
    for (key, value) in pairs {
        let parts: Vec<&str> = key.split('.').collect();
        // A dot at an end or two in a row is not a path.
        let parts = if parts.contains(&"") { vec![key.as_str()] } else { parts };
        let (last, path) = parts.split_last().expect("split gives at least one part");
        let mut table = &mut root;
        for part in path {
            let i = table.iter().position(|(k, _)| k == part).unwrap_or_else(|| {
                table.push((part.to_string(), Node::Table(Vec::new())));
                table.len() - 1
            });
            match &mut table[i].1 {
                Node::Table(inner) => table = inner,
                _ => bail!("{key}: a part of this name already has a value of its own"),
            }
        }
        if table.iter().any(|(k, _)| k == last) {
            bail!("{key}: this name already has values below it");
        }
        table.push((last.to_string(), Node::Text(value)));
    }
    Ok(Node::Table(root))
}

#[derive(Debug, serde::Serialize)]
pub struct Converted {
    pub input_path: String,
    pub input_format: Format,
    pub output_format: Format,
    pub output: String,
    pub output_path: Option<String>,
}

pub fn convert(input: &Path, from: Option<Format>, to: Format) -> Result<Converted> {
    let from = from
        .or_else(|| Format::of_file(input))
        .with_context(|| format!("cannot tell the format of {} from its name: add --from", input.display()))?;
    let content = fs::read_to_string(input).with_context(|| format!("cannot read {}", input.display()))?;
    let output = parse(&content, from)
        .with_context(|| format!("{} cannot be read as {from:?}", input.display()))
        .and_then(|node| render(&node, to))?;
    Ok(Converted { input_path: input.display().to_string(), input_format: from, output_format: to, output, output_path: None })
}

/// Writes a new file. An existing one is only replaced with `force`.
pub fn save(path: &Path, content: &str, force: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    // Config files often hold secrets, so a new one is for its owner only.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            anyhow::anyhow!("{} already exists: add --force to replace it", path.display())
        }
        _ => anyhow::Error::new(e).context(format!("cannot write {}", path.display())),
    })?;
    file.write_all(content.as_bytes()).with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Format; 4] = [Format::Json, Format::Yaml, Format::Toml, Format::Env];

    fn change(content: &str, from: Format, to: Format) -> String {
        render(&parse(content, from).unwrap(), to).unwrap()
    }

    #[test]
    fn strings_that_look_like_something_else_survive() {
        let tricky = [
            "no",
            "yes",
            "on",
            "null",
            "~",
            "true",
            "1.0",
            "1e3",
            "0x1F",
            "0o17",
            "017",
            "12:30",
            "2026-01-01",
            "",
            " ",
            " lead",
            "trail ",
            "a: b",
            "a #b",
            "#x",
            "- x",
            "[x",
            "{x",
            "*a",
            "&a",
            "!t",
            "%d",
            "@x",
            "`x",
            "it's",
            "say \"hi\"",
            "a\nb",
            "a\n",
            "\n",
            "a\r\nb",
            "tab\there",
            "back\\slash",
            "$HOME ${X}",
            "ünï日本",
            "---",
            "...",
            "=",
            "<<",
            ".inf",
            ".nan",
            "+1",
            "-",
            "?",
            "|",
            ">",
            "a\u{1}b",
            "_1",
            "1_000",
            "NaN",
            "\\n",
            "'",
            "\"",
        ];
        for to in ALL {
            let table = tricky.iter().enumerate();
            let node = Node::Table(table.map(|(i, s)| (format!("k{i}"), Node::Text(s.to_string()))).collect());
            let out = render(&node, to).unwrap();
            assert_eq!(parse(&out, to).unwrap(), node, "{to:?}\n{out}");
        }
    }

    #[test]
    fn nested_values_survive_and_keep_their_order() {
        let json = r#"{"z":1,"a":{"list":[1,2.5,true,{"x":"y"}],"n":-9223372036854775808},"m":[[1],[2]]}"#;
        let node = parse(json, Format::Json).unwrap();
        for to in [Format::Json, Format::Yaml] {
            let out = render(&node, to).unwrap();
            assert_eq!(parse(&out, to).unwrap(), node, "{out}");
            assert!(out.find('z') < out.find("list"));
        }
        let toml = render(&node, Format::Toml).unwrap();
        let back = render(&parse(&toml, Format::Toml).unwrap(), Format::Json).unwrap();
        let same: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert_eq!(same, serde_json::from_str::<serde_json::Value>(json).unwrap());
    }

    #[test]
    fn toml_dates_become_text() {
        let json = change("d = 2026-12-24T10:00:00Z\nt = 07:32:00\n", Format::Toml, Format::Json);
        assert_eq!(json, "{\n  \"d\": \"2026-12-24T10:00:00Z\",\n  \"t\": \"07:32:00\"\n}\n");
    }

    #[test]
    fn what_does_not_fit_is_an_error_with_its_place() {
        let error = |content, from, to| render(&parse(content, from).unwrap(), to).unwrap_err().to_string();
        use Format::*;
        assert!(error(r#"{"a":{"b":[1,null]}}"#, Json, Toml).contains("a.b.1 is null"));
        assert!(error("a = nan", Toml, Json).contains("a is NaN"));
        assert!(error(r#"{"a":18446744073709551615}"#, Json, Toml).contains("too large"));
        assert!(error("[1]", Json, Toml).contains("top level"));
        assert!(error("[1]", Json, Env).contains("top level"));
        assert!(error(r#"{"a":[]}"#, Json, Env).contains("a is empty"));
        assert!(error(r#"{"a b":1}"#, Json, Env).contains("cannot be a name"));
        assert!(error(r#"{"a.b":1,"a":{"b":2}}"#, Json, Env).contains("both be called a.b"));
    }

    #[test]
    fn broken_input_is_refused() {
        use Format::*;
        for (content, format) in [
            (r#"{"a":1,"a":2}"#, Json),
            (r#"{"a":123456789012345678901234}"#, Json),
            ("a: 1\na: 2\n", Yaml),
            ("a: 1\n---\nb: 2\n", Yaml),
            ("a = 1\na = 2\n", Toml),
            ("A=1\nA=2\n", Env),
            ("A=1\nA.B=2\n", Env),
            ("A.B=1\nA=2\n", Env),
            ("A='open\nB=2\n", Env),
            ("A='x' y\n", Env),
            ("just words\n", Env),
        ] {
            assert!(parse(content, format).is_err(), "{format:?}: {content}");
        }
    }

    #[test]
    fn errors_do_not_show_the_file() {
        for (content, format) in [
            ("ok: 1\nPASSWORD: 'hunter2\n  x: [", Format::Yaml),
            ("ok = 1\nPASSWORD = hunter2\n", Format::Toml),
            ("{\"PASSWORD\": hunter2}", Format::Json),
            ("PASSWORD hunter2", Format::Env),
        ] {
            let e = format!("{:#}", parse(content, format).unwrap_err());
            assert!(!e.contains("hunter2"), "{format:?}: {e}");
        }
    }

    #[test]
    fn yaml_that_grows_without_end_is_stopped() {
        let mut bomb = String::from("a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n");
        for i in 1..12 {
            let refs = vec![format!("*a{}", i - 1); 10].join(",");
            bomb += &format!("a{i}: &a{i} [{refs}]\n");
        }
        assert!(parse(&bomb, Format::Yaml).is_err());
    }

    #[test]
    fn dotenv_as_people_write_it() {
        let text = "\u{feff}# settings\r\nexport A=1\r\n B = two words # note\r\nC='x # y'\r\n\
            D=\"line1\\nline2\\$\" # note\nE=\nF=a#b\nG=\"two\nlines\"\nH=x=y\nI= # nothing\n";
        let pairs = parse_dotenv(text).unwrap();
        let shown: Vec<_> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            shown,
            [
                ("A", "1"),
                ("B", "two words"),
                ("C", "x # y"),
                ("D", "line1\nline2$"),
                ("E", ""),
                ("F", "a#b"),
                ("G", "two\nlines"),
                ("H", "x=y"),
                ("I", ""),
            ]
        );
    }

    #[test]
    fn env_and_json_nest_the_same_way() {
        let json = change("db.host=localhost\ndb.port=5432\nname=x\n", Format::Env, Format::Json);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value, serde_json::json!({"db":{"host":"localhost","port":"5432"},"name":"x"}));
        assert_eq!(change(&json, Format::Json, Format::Env), "db.host=localhost\ndb.port=5432\nname=x\n");
    }

    #[test]
    fn saving_does_not_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("out.json");
        save(&file, "first, and longer", false).unwrap();
        assert!(save(&file, "second", false).unwrap_err().to_string().contains("--force"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "first, and longer");
        save(&file, "second", true).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "second");
    }

    #[test]
    fn formats_by_file_name() {
        for (name, format) in [
            (".env", Some(Format::Env)),
            (".env.local", Some(Format::Env)),
            ("prod.env", Some(Format::Env)),
            (".environment.json", Some(Format::Json)),
            ("a.YML", Some(Format::Yaml)),
            ("README", None),
        ] {
            assert_eq!(Format::of_file(Path::new(name)), format, "{name}");
        }
    }
}
