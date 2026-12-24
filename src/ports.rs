//! Which programs on this computer are listening on a TCP port.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;

use crate::text::{self, Text, Tone, pad};

#[derive(Debug, Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port {
    pub port: u16,
    pub proto: &'static str,
    /// `None` when the system does not let us see whose it is.
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub address: IpAddr,
    /// It accepts connections on an address other computers may reach. A firewall may
    /// still stop them.
    pub beyond_this_computer: bool,
}

impl Port {
    fn new(address: IpAddr, port: u16, pid: Option<u32>, process: Option<String>) -> Self {
        let address = address.to_canonical();
        let beyond_this_computer = !address.is_loopback();
        Self { port, proto: "TCP", pid, process, address, beyond_this_computer }
    }
}

/// An open port and what it says when connected to.
#[derive(Debug, Serialize)]
pub struct Probed {
    #[serde(flatten)]
    pub port: Port,
    pub service: Option<&'static str>,
    pub latency_ms: Option<f64>,
    pub banner: Option<String>,
}

/// What usually runs on a port. A guess from the number alone.
pub fn usual(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        25 => "smtp",
        53 => "dns",
        80 | 8080 => "http",
        135 => "windows rpc",
        139 | 445 => "file sharing",
        443 | 8443 => "https",
        631 => "printing",
        1433 => "sql server",
        2375 | 2376 => "docker",
        3000 => "dev server",
        3306 => "mysql",
        3389 => "remote desktop",
        4200 => "angular",
        4321 => "astro",
        5173 => "vite",
        5432 => "postgresql",
        5672 => "rabbitmq",
        6379 => "redis",
        8000 => "dev server",
        8888 => "jupyter",
        9090 => "prometheus",
        9200 => "elasticsearch",
        11434 => "ollama",
        27017 => "mongodb",
        _ => return None,
    })
}

pub fn list() -> Result<Vec<Port>> {
    let ports: BTreeSet<Port> = system::list()?.into_iter().collect();
    Ok(ports.into_iter().collect())
}

#[cfg(windows)]
mod system {
    use super::*;
    use crate::run;
    use anyhow::{Context, bail};
    use std::net::SocketAddr;
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

    pub fn list() -> Result<Vec<Port>> {
        // By full path, so that nothing else named netstat is started.
        let root = std::env::var_os("SystemRoot").context("SystemRoot is not set")?;
        let netstat = std::path::Path::new(&root).join("System32").join("netstat.exe");
        let out = match run::run_at(&netstat, &["-ano"], Duration::from_secs(20)) {
            Ok(out) if out.ok() => out,
            _ => bail!("netstat did not answer"),
        };
        let mut system = System::new();
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
        let name = |pid: u32| match pid {
            0 => None,
            4 => Some("System".to_owned()),
            _ => system.process(Pid::from_u32(pid)).map(|p| p.name().to_string_lossy().into_owned()),
        };
        Ok(parse(&out.text(), name))
    }

    /// Reads `TCP  0.0.0.0:80  0.0.0.0:0  LISTENING  1234`. The word for LISTENING depends
    /// on the language of Windows, so a remote port of 0 is what counts.
    pub fn parse(text: &str, name: impl Fn(u32) -> Option<String>) -> Vec<Port> {
        let line = |line: &str| {
            let mut words = line.split_whitespace();
            if words.next()? != "TCP" {
                return None;
            }
            let local: SocketAddr = words.next()?.parse().ok()?;
            let remote: SocketAddr = words.next()?.parse().ok()?;
            let pid = words.last()?.parse().ok()?;
            (remote.port() == 0).then(|| Port::new(local.ip(), local.port(), Some(pid), name(pid)))
        };
        text.lines().filter_map(line).collect()
    }

    #[test]
    fn reads_netstat_in_any_language() {
        let text = "\nAktive Verbindungen\n\n  Proto  Lokale Adresse  Remoteadresse  Status  PID\n\
            \x20 TCP    0.0.0.0:135      0.0.0.0:0       ABHÖREN       1200\n\
            \x20 TCP    127.0.0.1:3000   0.0.0.0:0       LISTENING     77\n\
            \x20 TCP    [::1]:3000       [::]:0          LISTENING     78\n\
            \x20 TCP    10.0.0.2:50000   10.0.0.9:443    ESTABLISHED   99\n\
            \x20 UDP    0.0.0.0:53       *:*                           5\n";
        let ports = parse(text, |pid| Some(format!("p{pid}")));
        let seen: Vec<_> = ports.iter().map(|p| (p.port, p.pid.unwrap(), p.beyond_this_computer)).collect();
        assert_eq!(seen, [(135, 1200, true), (3000, 77, false), (3000, 78, false)]);
    }
}

#[cfg(target_os = "linux")]
mod system {
    use super::*;
    use anyhow::Context;
    use std::collections::HashMap;
    use std::fs;
    use std::net::SocketAddr;

    pub fn list() -> Result<Vec<Port>> {
        let v4 = fs::read_to_string("/proc/net/tcp").context("cannot read /proc/net/tcp")?;
        let v6 = fs::read_to_string("/proc/net/tcp6").unwrap_or_default(); // IPv6 may be off
        let owners = owners();
        let sockets = parse(&v4).into_iter().chain(parse(&v6));
        let port = |(at, inode): (SocketAddr, u64)| {
            let pid = owners.get(&inode).copied();
            let name = pid.and_then(|p| fs::read_to_string(format!("/proc/{p}/comm")).ok());
            Port::new(at.ip(), at.port(), pid, name.map(|n| n.trim_end().to_owned()))
        };
        Ok(sockets.map(port).collect())
    }

    /// Socket number to process, for the processes we are allowed to look at.
    fn owners() -> HashMap<u64, u32> {
        let mut owners = HashMap::new();
        let processes = fs::read_dir("/proc").into_iter().flatten().flatten();
        for pid in processes.filter_map(|p| p.file_name().to_str()?.parse::<u32>().ok()) {
            let files = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
            for link in files.filter_map(|f| fs::read_link(f.path()).ok()) {
                let link = link.to_string_lossy();
                let inode = link.strip_prefix("socket:[").and_then(|l| l.strip_suffix(']'));
                if let Some(inode) = inode.and_then(|i| i.parse().ok()) {
                    // The lowest number is the main process, not one of its workers.
                    let owner = owners.entry(inode).or_insert(pid);
                    *owner = pid.min(*owner);
                }
            }
        }
        owners
    }

    /// Listening sockets (state 0A) in the kernel's table, with their socket number.
    pub fn parse(table: &str) -> Vec<(SocketAddr, u64)> {
        let line = |line: &str| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let (ip, port) = words.get(1)?.split_once(':')?;
            if *words.get(3)? != "0A" {
                return None;
            }
            let at = SocketAddr::new(address(ip)?, u16::from_str_radix(port, 16).ok()?);
            Some((at, words.get(9)?.parse().ok()?))
        };
        table.lines().skip(1).filter_map(line).collect()
    }

    /// The table shows addresses as 32-bit numbers in the processor's own byte order.
    fn address(hex: &str) -> Option<IpAddr> {
        let words = (0..hex.len() / 8).map(|i| u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok());
        let bytes: Vec<u8> = words.collect::<Option<Vec<_>>>()?.iter().flat_map(|w| w.to_ne_bytes()).collect();
        if let Ok(v4) = <[u8; 4]>::try_from(&bytes[..]) {
            return Some(v4.into());
        }
        <[u8; 16]>::try_from(&bytes[..]).ok().map(IpAddr::from)
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn reads_the_kernel_table() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20  0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 31337 1 0 100 0 0 10 0\n\
            \x20  1: 0100007F:0CEA 0100007F:C350 01 00000000:00000000 00:00000000 00000000   999        0 31338 1 0 100 0 0 10 0\n\
            \x20  2: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 0:0 00:0 0 0 0 7 1 0\n";
        let seen: Vec<_> = parse(table).iter().map(|(a, i)| format!("{a} {i}")).collect();
        assert_eq!(seen, ["127.0.0.1:3306 31337", "[::1]:5432 7"]);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod system {
    use super::*;
    use crate::run::{self, Fail};
    use anyhow::bail;

    pub fn list() -> Result<Vec<Port>> {
        // -F prints one field per line, made for programs to read.
        let args = ["-nP", "-iTCP", "-sTCP:LISTEN", "-FpcnPt"];
        match run::run("lsof", &args, Duration::from_secs(20)) {
            // lsof also uses code 1 when nothing is listening.
            Ok(out) if out.ok() || out.stdout.is_empty() || out.code == Some(1) => Ok(parse(&out.text())),
            Err(Fail::NotFound) => bail!("lsof is not installed"),
            _ => bail!("lsof did not answer"),
        }
    }

    pub fn parse(text: &str) -> Vec<Port> {
        let (mut pid, mut name, mut v6) = (None, None, false);
        let mut ports = Vec::new();
        for line in text.lines().filter(|l| l.is_ascii() || l.starts_with('c')) {
            let Some((kind, value)) = line.split_at_checked(1) else { continue };
            match kind {
                "p" => (pid, name) = (value.parse().ok(), None),
                "c" => name = Some(value.to_owned()),
                "t" => v6 = value == "IPv6",
                "n" => {
                    let Some((ip, port)) = value.rsplit_once(':') else { continue };
                    let any: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
                    let ip = ip.trim_matches(['[', ']']);
                    let ip = ip.split('%').next().unwrap_or(ip);
                    let ip = if ip == "*" { Some(any) } else { ip.parse().ok() };
                    if let (Some(ip), Ok(port)) = (ip, port.parse()) {
                        ports.push(Port::new(ip, port, pid, name.clone()));
                    }
                }
                _ => {}
            }
        }
        ports
    }

    #[test]
    fn reads_lsof() {
        let text = "p501\ncnode server\nf23\ntIPv6\nPTCP\nn*:3000\nf24\ntIPv4\nPTCP\nn127.0.0.1:9229\n\
            p77\ncpostgres\nf5\ntIPv6\nPTCP\nn[::1]:5432\n";
        let seen: Vec<_> = parse(text).iter().map(|p| format!("{} {} {}", p.process.as_deref().unwrap(), p.address, p.port)).collect();
        assert_eq!(seen, ["node server :: 3000", "node server 127.0.0.1 9229", "postgres ::1 5432"]);
    }
}

/// Reads `8000-9000`.
pub fn parse_range(s: &str) -> Result<(u16, u16), String> {
    let parse = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p > 0);
    match s.split_once('-').map(|(a, b)| (parse(a), parse(b))) {
        Some((Some(a), Some(b))) if a <= b => Ok((a, b)),
        _ => Err("use FIRST-LAST, such as 8000-9000".into()),
    }
}

/// The same list without connecting to anything.
pub fn unprobed(ports: Vec<Port>) -> Vec<Probed> {
    let entry = |port: Port| Probed { service: usual(port.port), port, latency_ms: None, banner: None };
    ports.into_iter().map(entry).collect()
}

/// Connects to each listening port and notes what it says about itself.
pub fn probe(ports: Vec<Port>) -> Vec<Probed> {
    std::thread::scope(|s| {
        let mut probed = Vec::new();
        for group in ports.chunks(32) {
            let running: Vec<_> = group.iter().map(|p| s.spawn(|| probe_one(p.clone()))).collect();
            probed.extend(running.into_iter().map(|h| h.join().expect("a probe panicked")));
        }
        probed
    })
}

fn probe_one(port: Port) -> Probed {
    let ip = match port.address {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let start = Instant::now();
    let stream = TcpStream::connect_timeout(&(ip, port.port).into(), Duration::from_secs(1)).ok();
    let latency_ms = stream.is_some().then(|| (start.elapsed().as_secs_f64() * 1e4).round() / 10.0);
    let banner = stream.and_then(|s| banner(s, port.port));
    Probed { service: usual(port.port), port, latency_ms, banner }
}

fn banner(mut stream: TcpStream, port: u16) -> Option<String> {
    let wait = Duration::from_millis(500);
    stream.set_read_timeout(Some(wait)).ok()?;
    stream.set_write_timeout(Some(wait)).ok()?;
    // SSH, mail and database servers speak first. Only ports that normally carry HTTP
    // are asked something.
    if matches!(port, 80 | 3000 | 4200 | 4321 | 5000 | 5173 | 5500 | 8000 | 8080 | 8888 | 9090 | 9200) {
        stream.write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n").ok()?;
    }
    let mut buffer = [0; 1024];
    let read = stream.read(&mut buffer).ok()?;
    let text = String::from_utf8_lossy(&buffer[..read]);
    let first = text.lines().next().unwrap_or("");
    let server = text.lines().skip(1).find_map(|l| {
        let (key, value) = l.split_once(':')?;
        key.eq_ignore_ascii_case("server").then(|| value.trim())
    });
    // Binary greetings, such as MySQL's, are not worth showing.
    let printable = |s: &str| !s.contains(|c: char| c.is_control() || c == '\u{fffd}');
    let shown = match server {
        Some(server) => format!("{} ({server})", first.trim()),
        None => first.trim().to_owned(),
    };
    (!shown.is_empty() && printable(&shown)).then(|| shown.chars().take(120).collect())
}

pub fn report(ports: &[Probed]) -> Text {
    let mut t = Text::new("Listening TCP ports");
    if ports.is_empty() {
        t.note(Tone::Plain, "None.");
        return t;
    }
    t.line([(Tone::Dim, "   PORT  PROCESS                      PID  ADDRESS")]);
    for p in ports {
        let Port { port, pid, process, address, beyond_this_computer, .. } = &p.port;
        let pid = pid.map_or("-".to_owned(), |p| p.to_string());
        let (tone, shown) = match beyond_this_computer {
            true if address.is_unspecified() => (Tone::Warn, format!("{address} (all networks)")),
            true => (Tone::Warn, address.to_string()),
            false => (Tone::Plain, address.to_string()),
        };
        let mut line = vec![
            (Tone::Strong, format!("  {port:>5}  ")),
            (Tone::Good, pad(process.as_deref().unwrap_or("not visible"), 22)),
            (Tone::Dim, format!(" {pid:>9}  ")),
            (tone, shown),
        ];
        if let Some(usual) = p.service {
            line.push((Tone::Dim, format!("  usually {usual}")));
        }
        t.push(line);
        if let Some(banner) = &p.banner {
            t.line([(Tone::Accent, format!("         {banner}"))]);
        }
    }
    t.blank();
    let open = ports.iter().filter(|p| p.port.beyond_this_computer).count();
    t.note(
        Tone::Plain,
        &format!("{}, {open} of them reachable from other computers unless a firewall stops it", text::count(ports.len(), "port", "ports")),
    );
    if ports.iter().any(|p| p.port.process.is_none()) {
        t.note(Tone::Dim, "Some belong to another user. Administrators see their names.");
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_our_own_listener_and_its_greeting() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut c, _)) = server.accept() {
                let _ = c.write_all(b"SSH-2.0-test\r\n");
            }
        });
        let mine: Vec<Port> = list().unwrap().into_iter().filter(|p| p.port == port).collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].pid, Some(std::process::id()));
        assert!(mine[0].process.is_some() && !mine[0].beyond_this_computer);
        let probed = probe(mine);
        assert_eq!(probed[0].banner.as_deref(), Some("SSH-2.0-test"));
        assert!(report(&probed).plain().contains("SSH-2.0-test"));
    }

    #[test]
    fn a_mapped_loopback_address_is_still_this_computer() {
        let p = Port::new("::ffff:127.0.0.1".parse().unwrap(), 1, None, None);
        assert!(!p.beyond_this_computer);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("8000-9000"), Ok((8000, 9000)));
        for bad in ["9000-8000", "0-10", "80", "1-70000", "a-b", ""] {
            assert!(parse_range(bad).is_err(), "{bad}");
        }
    }
}
