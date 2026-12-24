//! Makes one HTTP request and shows where the time went.
//!
//! Uses its own sockets, because ordinary HTTP libraries do not report the separate steps.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use serde::Serialize;
use url::{Host, Url};

use crate::text::{self, Text, Tone, pad};

const MAX_BODY: u64 = 10 << 20;
const MAX_HEAD: u64 = 256 << 10;
const MAX_REDIRECTS: usize = 10;
const TIME_LIMIT: Duration = Duration::from_secs(60);

pub struct Request {
    pub url: String,
    pub method: Option<String>,
    pub headers: Vec<String>,
    pub data: Option<String>,
    pub follow: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Timing {
    pub dns_ms: f64,
    pub tcp_ms: f64,
    pub tls_ms: Option<f64>,
    pub server_ms: f64,
    pub transfer_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_until_expiry: i64,
    pub key: String,
    pub names: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Hop {
    pub url: String,
    pub status_code: u16,
    pub location: String,
    pub time_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct Header {
    pub header: &'static str,
    pub present: bool,
    pub purpose: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Outcome {
    pub url: String,
    pub method: String,
    pub status_code: u16,
    pub status_line: String,
    pub remote_addr: String,
    pub timing: Timing,
    /// A header sent more than once has its values joined with a comma.
    pub headers: BTreeMap<String, String>,
    pub body_size: u64,
    /// Reading stopped at 10 MB.
    pub body_cut: bool,
    pub tls_version: Option<String>,
    pub certificate: Option<Certificate>,
    pub redirects: Vec<Hop>,
    pub security_headers: Vec<Header>,
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e4).round() / 10.0
}

// ---- the request ----

fn parse_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|e| anyhow!("not a web address: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("the address must start with http:// or https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("leave the login out of the address and send it with -H 'Authorization: ...'");
    }
    Ok(parsed)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn parse_headers(headers: &[String]) -> Result<Vec<(String, String)>> {
    let parse = |h: &String| {
        // The value is not repeated in messages: it may be a token.
        let (name, value) = h.split_once(':').context("a header looks like 'Name: value'")?;
        if !is_token(name) {
            bail!("{name:?} is not a valid header name");
        }
        if value.contains(|c: char| c.is_control() && c != '\t') {
            bail!("the value of {name} has a line break or control character in it");
        }
        let fixed = ["content-length", "transfer-encoding", "connection"];
        if fixed.iter().any(|f| name.eq_ignore_ascii_case(f)) {
            bail!("devpulse sets {name} itself");
        }
        Ok((name.to_owned(), value.trim().to_owned()))
    };
    headers.iter().map(parse).collect()
}

fn build(url: &Url, method: &str, headers: &[(String, String)], body: Option<&str>) -> Vec<u8> {
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path = format!("{path}?{query}");
    }
    let host = url.host_str().unwrap_or_default();
    let host = url.port().map_or(host.to_owned(), |p| format!("{host}:{p}"));
    let agent = concat!("devpulse/", env!("CARGO_PKG_VERSION"));
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in [("Host", host.as_str()), ("User-Agent", agent), ("Accept", "*/*")] {
        if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            request += &format!("{name}: {value}\r\n");
        }
    }
    for (name, value) in headers {
        request += &format!("{name}: {value}\r\n");
    }
    if let Some(body) = body {
        request += &format!("Content-Length: {}\r\n", body.len());
    }
    request += "Connection: close\r\n\r\n";
    request += body.unwrap_or_default();
    request.into_bytes()
}

// ---- the connection ----

/// A socket that gives up when the whole request has taken too long.
struct Timed {
    socket: TcpStream,
    end: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(ErrorKind::TimedOut.into()) } else { Ok(left) }
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.left()?))?;
        self.socket.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.left()?))?;
        self.socket.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

/// Leaves the decision to the system's own certificate check, and remembers the
/// certificate so that it can be shown when that check says no.
#[derive(Debug)]
struct Remember {
    check: Arc<dyn ServerCertVerifier>,
    seen: Mutex<Option<CertificateDer<'static>>>,
}

impl ServerCertVerifier for Remember {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.seen.lock().unwrap() = Some(cert.clone().into_owned());
        self.check.verify_server_cert(cert, chain, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.check.supported_verify_schemes()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The system's certificate check.
fn system_check() -> Result<Arc<dyn ServerCertVerifier>> {
    let check = rustls_platform_verifier::Verifier::new(provider()).context("cannot load the system's trusted certificates")?;
    Ok(Arc::new(check))
}

struct Tls {
    config: Arc<ClientConfig>,
    remember: Arc<Remember>,
}

impl Tls {
    fn new(check: Arc<dyn ServerCertVerifier>) -> Result<Self> {
        let remember = Arc::new(Remember { check, seen: Mutex::new(None) });
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(remember.clone())
            .with_no_client_auth();
        Ok(Self { config: Arc::new(config), remember })
    }

    fn connect(&self, name: ServerName<'static>, mut socket: Timed) -> Result<StreamOwned<ClientConnection, Timed>> {
        let mut tls = ClientConnection::new(self.config.clone(), name)?;
        while tls.is_handshaking() {
            if let Err(e) = tls.complete_io(&mut socket) {
                let about = self.certificate().map(|c| {
                    let names = if c.names.is_empty() { c.subject } else { c.names.join(", ") };
                    format!(" (its certificate is for {names}, from {}, valid {} to {})", c.issuer, c.not_before, c.not_after)
                });
                bail!("no secure connection: {}{}", explain(&e), about.unwrap_or_default());
            }
        }
        Ok(StreamOwned::new(tls, socket))
    }

    fn certificate(&self) -> Option<Certificate> {
        certificate(self.remember.seen.lock().unwrap().as_ref()?)
    }
}

/// The system's words for a time limit are unclear ("os error 10060").
fn explain(e: &io::Error) -> String {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "the server took too long".into(),
        ErrorKind::UnexpectedEof => "the server closed the connection too early".into(),
        _ => e.to_string(),
    }
}

fn certificate(der: &[u8]) -> Option<Certificate> {
    use x509_parser::prelude::*;
    use x509_parser::public_key::PublicKey;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let common = |name: &X509Name| {
        let mut names = name.iter_common_name();
        names.next().and_then(|n| n.as_str().ok()).map_or(name.to_string(), str::to_owned)
    };
    let organisation = cert.issuer().iter_organization().next();
    let organisation = organisation.and_then(|o| o.as_str().ok());
    let issuer = common(cert.issuer());
    let key = match cert.public_key().parsed() {
        // The size leaves out the zero byte that keeps the number positive.
        Ok(PublicKey::RSA(k)) => format!("RSA {}", significant_bits(k.modulus)),
        Ok(PublicKey::EC(k)) => format!("ECDSA {}", k.key_size()),
        _ if cert.public_key().algorithm.algorithm.to_id_string() == "1.3.101.112" => "Ed25519".to_owned(),
        _ => cert.public_key().algorithm.algorithm.to_id_string(),
    };
    let names = cert.subject_alternative_name().ok().flatten();
    let names = names.map(|n| n.value.general_names.as_slice()).unwrap_or_default();
    let names = names.iter().filter_map(|n| match n {
        GeneralName::DNSName(name) => Some(name.to_string()),
        GeneralName::IPAddress(ip) => match ip.len() {
            4 => <[u8; 4]>::try_from(*ip).ok().map(|ip| std::net::Ipv4Addr::from(ip).to_string()),
            _ => <[u8; 16]>::try_from(*ip).ok().map(|ip| std::net::Ipv6Addr::from(ip).to_string()),
        },
        _ => None,
    });
    let day = |t: ASN1Time| {
        let d = t.to_datetime();
        format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let validity = cert.validity();
    Some(Certificate {
        subject: common(cert.subject()),
        issuer: match organisation {
            Some(o) if o != issuer => format!("{o} ({issuer})"),
            _ => issuer,
        },
        not_before: day(validity.not_before),
        not_after: day(validity.not_after),
        days_until_expiry: (validity.not_after.timestamp() - now).div_euclid(86400),
        key,
        names: names.collect(),
    })
}

fn significant_bits(number: &[u8]) -> usize {
    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let number = &number[start..];
    number.first().map_or(0, |first| number.len() * 8 - first.leading_zeros() as usize)
}

// ---- the answer ----

struct Head {
    status_line: String,
    code: u16,
    headers: Vec<(String, String)>,
}

impl Head {
    fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

fn read_line(r: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn read_head(r: &mut impl BufRead) -> Result<Head> {
    let mut r = r.take(MAX_HEAD);
    let result = (|| {
        let status_line = read_line(&mut r)?;
        let mut words = status_line.split(' ');
        let version = words.next().unwrap_or_default();
        let code = words.next().and_then(|c| c.parse().ok()).filter(|c| (100..1000).contains(c));
        let (true, Some(code)) = (version.starts_with("HTTP/1."), code) else {
            bail!("the server did not answer with HTTP/1.1");
        };
        let mut headers = Vec::new();
        loop {
            let line = read_line(&mut r)?;
            if line.is_empty() {
                return Ok(Head { status_line, code, headers });
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_lowercase(), value.trim().to_owned()));
            }
        }
    })();
    if r.limit() == 0 {
        bail!("the headers of the answer are too long");
    }
    result.map_err(|e| match e.downcast::<io::Error>() {
        Ok(e) => anyhow!("{}", explain(&e)),
        Err(e) => e,
    })
}

/// Reads and drops up to `length` bytes, keeping to the size limit.
fn skip(r: &mut impl Read, length: u64, total: &mut u64) -> io::Result<bool> {
    let room = MAX_BODY - *total;
    let read = io::copy(&mut r.take(length.min(room)), &mut io::sink())?;
    *total += read;
    if read < length.min(room) {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(length <= room)
}

/// Size of the body, and whether it was cut at the limit.
fn read_body(r: &mut impl BufRead, head: &Head, method: &str) -> io::Result<(u64, bool)> {
    let mut total = 0;
    if method == "HEAD" || matches!(head.code, 204 | 304) {
        return Ok((0, false));
    }
    let bad = |what| io::Error::new(ErrorKind::InvalidData, what);
    if head.get("transfer-encoding").is_some_and(|e| e.to_lowercase().ends_with("chunked")) {
        loop {
            let mut line = r.by_ref().take(4096);
            let line = read_line(&mut line)?;
            let digits = line.split(';').next().unwrap_or_default().trim();
            let length = u64::from_str_radix(digits, 16).map_err(|_| bad("the answer is garbled"))?;
            if length == 0 {
                return Ok((total, false));
            }
            if !skip(r, length, &mut total)? {
                return Ok((total, true));
            }
            if !read_line(&mut r.by_ref().take(2))?.is_empty() {
                return Err(bad("the answer is garbled"));
            }
        }
    }
    if let Some(length) = head.get("content-length") {
        let length = length.parse().map_err(|_| bad("the answer has a wrong Content-Length"))?;
        return Ok((total, !skip(r, length, &mut total)?)).map(|(_, cut)| (total, cut));
    }
    // No length given: the body ends when the server hangs up, politely or not.
    let mut buffer = [0; 16 << 10];
    loop {
        match r.read(&mut buffer) {
            Ok(0) => return Ok((total, false)),
            Ok(n) => total += n as u64,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok((total, false)),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        if total >= MAX_BODY {
            return Ok((total, true));
        }
    }
}

struct Answer {
    head: Head,
    timing: Timing,
    remote: SocketAddr,
    body_size: u64,
    body_cut: bool,
    tls: Option<(String, Certificate)>,
}

fn exchange(url: &Url, method: &str, request: &[u8], tls: Option<&Tls>) -> Result<Answer> {
    let host = url.host().context("the address has no host")?;
    let port = url.port_or_known_default().context("the address has no port")?;
    let start = Instant::now();
    let end = start + TIME_LIMIT;

    let addresses: Vec<SocketAddr> = match &host {
        Host::Domain(name) => (*name, port).to_socket_addrs().with_context(|| format!("cannot find {name}"))?.collect(),
        Host::Ipv4(ip) => vec![(*ip, port).into()],
        Host::Ipv6(ip) => vec![(*ip, port).into()],
    };
    let dns = start.elapsed();

    // A name may have an address that does not work here, often its IPv6 one.
    let step = Instant::now();
    let mut problem = format!("cannot find {host}");
    let mut socket = None;
    for address in &addresses {
        let left = end.saturating_duration_since(Instant::now()).min(Duration::from_secs(10));
        match TcpStream::connect_timeout(address, left.max(Duration::from_millis(1))) {
            Ok(s) => {
                socket = Some((s, *address));
                break;
            }
            Err(e) => problem = format!("cannot connect to {address}: {}", explain(&e)),
        }
    }
    let (socket, remote) = socket.ok_or_else(|| anyhow!(problem))?;
    let _ = socket.set_nodelay(true);
    let socket = Timed { socket, end };
    let tcp = step.elapsed();

    let step = Instant::now();
    let mut secure = None;
    let stream: Box<dyn Stream> = match tls {
        Some(tls) => {
            let name = match &host {
                Host::Domain(name) => ServerName::try_from(name.to_string())?,
                Host::Ipv4(ip) => ServerName::from(std::net::IpAddr::from(*ip)),
                Host::Ipv6(ip) => ServerName::from(std::net::IpAddr::from(*ip)),
            };
            let stream = tls.connect(name, socket)?;
            let version = stream.conn.protocol_version().and_then(|v| v.as_str());
            let version = version.unwrap_or("TLS").replace("TLSv", "TLS ").replace('_', ".");
            secure = tls.certificate().map(|c| (version, c));
            Box::new(stream)
        }
        None => Box::new(socket),
    };
    let handshake = tls.map(|_| step.elapsed());

    let step = Instant::now();
    let mut stream = BufReader::new(stream);
    let out = stream.get_mut();
    out.write_all(request).and_then(|_| out.flush()).map_err(|e| anyhow!("{}", explain(&e)))?;
    if let Err(e) = stream.fill_buf() {
        bail!("no answer: {}", explain(&e));
    }
    let server = step.elapsed();

    let step = Instant::now();
    let mut head = read_head(&mut stream)?;
    while (100..200).contains(&head.code) && head.code != 101 {
        head = read_head(&mut stream)?;
    }
    let (body_size, body_cut) =
        read_body(&mut stream, &head, method).map_err(|e| anyhow!("the answer stopped halfway: {}", explain(&e)))?;
    let timing = Timing {
        dns_ms: ms(dns),
        tcp_ms: ms(tcp),
        tls_ms: handshake.map(ms),
        server_ms: ms(server),
        transfer_ms: ms(step.elapsed()),
        total_ms: ms(start.elapsed()),
    };
    Ok(Answer { head, timing, remote, body_size, body_cut, tls: secure })
}

// ---- redirects ----

pub fn fetch(request: &Request) -> Result<Outcome> {
    fetch_with(request, None)
}

/// `check` replaces the system's certificate check in tests.
fn fetch_with(request: &Request, check: Option<Arc<dyn ServerCertVerifier>>) -> Result<Outcome> {
    let mut url = parse_url(&request.url)?;
    let mut headers = parse_headers(&request.headers)?;
    let mut data = request.data.as_deref();
    let default = if data.is_some() { "POST" } else { "GET" };
    let mut method = request.method.as_deref().unwrap_or(default).to_owned();
    if !is_token(&method) {
        bail!("{method:?} is not a valid method");
    }
    let mut redirects = Vec::new();
    let mut tls = None;
    loop {
        if url.scheme() == "https" && tls.is_none() {
            // Made before the clock starts: reading the system's certificates takes time.
            let check = check.clone().map_or_else(system_check, Ok)?;
            tls = Some(Tls::new(check)?);
        }
        let secure = tls.as_ref().filter(|_| url.scheme() == "https");
        let bytes = build(&url, &method, &headers, data);
        let answer = exchange(&url, &method, &bytes, secure)?;
        let head = &answer.head;
        let location = head.get("location").filter(|_| matches!(head.code, 301 | 302 | 303 | 307 | 308));
        if let (true, Some(location)) = (request.follow, location) {
            if redirects.len() == MAX_REDIRECTS {
                bail!("stopped after {MAX_REDIRECTS} redirects");
            }
            let next = url.join(location).map_err(|e| anyhow!("redirected to nowhere: {e}"))?;
            let next = parse_url(next.as_str()).context("redirected to an address that cannot be used")?;
            redirects.push(Hop {
                url: url.to_string(),
                status_code: head.code,
                location: next.to_string(),
                time_ms: answer.timing.total_ms,
            });
            if head.code == 303 && method != "HEAD" || matches!(head.code, 301 | 302) && method == "POST" {
                method = "GET".into();
                data = None;
                headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
            }
            if next.origin() != url.origin() {
                // What was meant for one site is not for another. A custom header may be a
                // key too, so only harmless ones go along.
                let harmless = ["accept", "accept-language", "user-agent", "content-type"];
                headers.retain(|(n, _)| harmless.iter().any(|h| n.eq_ignore_ascii_case(h)));
                if data.is_some() {
                    bail!("the site wants the data sent on to {next}, which devpulse does not do");
                }
            }
            url = next;
            continue;
        }
        let security_headers = security(head, url.scheme() == "https");
        let mut all = BTreeMap::<String, String>::new();
        for (name, value) in &head.headers {
            let joined = |old: &mut String| *old = format!("{old}, {value}");
            all.entry(name.clone()).and_modify(joined).or_insert_with(|| value.clone());
        }
        let (tls_version, certificate) = answer.tls.unzip();
        return Ok(Outcome {
            url: url.to_string(),
            method,
            status_code: head.code,
            status_line: head.status_line.clone(),
            remote_addr: answer.remote.to_string(),
            timing: answer.timing,
            headers: all,
            body_size: answer.body_size,
            body_cut: answer.body_cut,
            tls_version,
            certificate,
            redirects,
            security_headers,
        });
    }
}

fn security(head: &Head, https: bool) -> Vec<Header> {
    let has = |name| head.get(name).is_some();
    let frames = head.headers.iter().any(|(n, v)| n == "content-security-policy" && v.to_lowercase().contains("frame-ancestors"));
    let mut list = vec![
        ("content-security-policy", has("content-security-policy"), "limits what a page may load and run"),
        ("x-content-type-options", has("x-content-type-options"), "stops browsers guessing file types"),
        ("x-frame-options", has("x-frame-options") || frames, "stops other sites framing the page (frame-ancestors counts too)"),
        ("referrer-policy", has("referrer-policy"), "limits what other sites learn from links"),
        ("permissions-policy", has("permissions-policy"), "switches off camera, location and the like"),
    ];
    if https {
        let hsts = ("strict-transport-security", has("strict-transport-security"), "keeps visitors on https");
        list.insert(0, hsts);
    }
    list.into_iter().map(|(header, present, purpose)| Header { header, present, purpose }).collect()
}

pub fn report(o: &Outcome) -> Text {
    let mut t = Text::new(&format!("{} {}", o.method, o.url));
    for hop in &o.redirects {
        let downgrade = hop.url.starts_with("https:") && hop.location.starts_with("http:");
        t.line([
            (Tone::Warn, format!("  {} ", hop.status_code)),
            (Tone::Plain, format!("{} ", hop.url)),
            (Tone::Dim, format!("({} ms)", hop.time_ms)),
            (Tone::Bad, if downgrade { "  leaves https".into() } else { String::new() }),
        ]);
    }
    let tone = match o.status_code {
        200..=299 => Tone::Good,
        300..=399 => Tone::Warn,
        _ => Tone::Bad,
    };
    t.note(tone, &o.status_line);
    t.note(Tone::Dim, &format!("from {}", o.remote_addr));

    t.heading("Time");
    let c = &o.timing;
    let steps = [
        ("name lookup", Some(c.dns_ms)),
        ("connect", Some(c.tcp_ms)),
        ("secure connection", c.tls_ms),
        ("server wait", Some(c.server_ms)),
        ("download", Some(c.transfer_ms)),
    ];
    let longest = steps.iter().filter_map(|s| s.1).fold(0.1, f64::max);
    for (name, time) in steps.iter().filter_map(|(n, t)| Some((n, (*t)?))) {
        let bar = "█".repeat((time / longest * 30.0).round() as usize);
        t.line([(Tone::Plain, pad(&format!("  {name}"), 21)), (Tone::Strong, format!("{time:>8.1} ms  ")), (Tone::Accent, bar)]);
    }
    t.line([(Tone::Strong, format!("  {:<19}{:>8.1} ms", "total", c.total_ms))]);

    t.heading("Body");
    let cut = if o.body_cut { " and more: reading stopped there" } else { "" };
    t.note(Tone::Plain, &format!("{}{cut}", text::size(o.body_size)));

    if let Some(cert) = &o.certificate {
        t.heading("Certificate");
        let days = cert.days_until_expiry;
        let tone = if days < 14 { Tone::Warn } else { Tone::Good };
        let (first, more) = cert.names.split_at(cert.names.len().min(6));
        let names = match more.len() {
            0 => first.join(", "),
            n => format!("{} and {n} more", first.join(", ")),
        };
        t.note(Tone::Plain, &format!("for      {}", if names.is_empty() { &cert.subject } else { &names }));
        t.note(Tone::Plain, &format!("from     {}", cert.issuer));
        t.line([(Tone::Plain, format!("  until    {} ", cert.not_after)), (tone, format!("({days} days left)"))]);
        t.note(Tone::Plain, &format!("key      {}, {}", cert.key, o.tls_version.as_deref().unwrap_or("TLS")));
    }

    t.heading("Protective headers");
    for h in &o.security_headers {
        let (tone, word) = if h.present { (Tone::Good, "yes") } else { (Tone::Warn, "no") };
        t.line([(tone, format!("  {word:<5}")), (Tone::Plain, pad(h.header, 28)), (Tone::Dim, h.purpose.to_owned())]);
    }

    t.heading("Headers");
    for (name, value) in &o.headers {
        t.line([(Tone::Dim, format!("  {name}: ")), (Tone::Plain, value.clone())]);
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc::{Receiver, channel};

    /// Answers one connection for each reply, and hands over what it was asked.
    fn server(replies: Vec<String>) -> (u16, Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (send, receive) = channel();
        std::thread::spawn(move || {
            for reply in replies {
                let (mut c, _) = listener.accept().unwrap();
                let _ = send.send(read_request(&mut c));
                let _ = c.write_all(reply.as_bytes());
            }
        });
        (port, receive)
    }

    fn read_request(c: &mut dyn Read) -> String {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let n = c.read(&mut buffer).unwrap_or(0);
            request.extend(&buffer[..n]);
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: "));
                if body.len() >= length.map_or(0, |l| l.parse().unwrap()) {
                    return text;
                }
            }
            if n == 0 {
                return text;
            }
        }
    }

    fn get(url: String) -> Request {
        Request { url, method: None, headers: vec![], data: None, follow: false }
    }

    fn one(reply: &str) -> Result<Outcome> {
        let (port, _asked) = server(vec![reply.to_owned()]);
        fetch(&get(format!("http://127.0.0.1:{port}/")))
    }

    #[test]
    fn sends_a_proper_request() {
        let (port, asked) = server(vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".into()]);
        let o = fetch(&Request {
            headers: vec!["accept: text/html".into(), "X-Key: a:b".into()],
            data: Some("héllo".into()),
            ..get(format!("http://localhost:{port}?q=1#part"))
        })
        .unwrap();
        let asked = asked.recv().unwrap();
        assert!(asked.starts_with("POST /?q=1 HTTP/1.1\r\n"), "{asked}");
        assert!(asked.contains(&format!("\r\nHost: localhost:{port}\r\n")));
        assert!(asked.contains("\r\nContent-Length: 6\r\n") && asked.contains("\r\nX-Key: a:b\r\n"));
        assert_eq!(asked.to_lowercase().matches("accept:").count(), 1);
        assert!(asked.ends_with("\r\n\r\nhéllo"));
        assert_eq!((o.status_code, o.body_size, o.body_cut), (200, 2, false));
        assert!(o.timing.tls_ms.is_none() && o.timing.total_ms > 0.0);
    }

    #[test]
    fn the_default_port_is_left_out_of_host() {
        let url = parse_url("http://example.com:80/a").unwrap();
        let text = String::from_utf8(build(&url, "GET", &[], None)).unwrap();
        assert!(text.contains("\r\nHost: example.com\r\n"), "{text}");
        let url = parse_url("https://[::1]:8443/").unwrap();
        let text = String::from_utf8(build(&url, "GET", &[], None)).unwrap();
        assert!(text.contains("\r\nHost: [::1]:8443\r\n"), "{text}");
    }

    #[test]
    fn bodies_are_measured_right() {
        let size = |reply: &str| one(reply).unwrap().body_size;
        assert_eq!(size("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\n"), 15);
        assert_eq!(size("HTTP/1.0 200 OK\r\n\r\nuntil the end"), 13);
        assert_eq!(size("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n"), 0);
        assert_eq!(size("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"), 3);
    }

    #[test]
    fn a_broken_answer_is_an_error() {
        for reply in [
            "",
            "SSH-2.0-OpenSSH_9.9\r\n",
            "HTTP/1.1 abc\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Le",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ] {
            assert!(one(reply).is_err(), "{reply:?}");
        }
        let long = format!("HTTP/1.1 200 OK\r\nA: {}\r\n\r\n", "x".repeat(MAX_HEAD as usize));
        assert!(one(&long).unwrap_err().to_string().contains("too long"));
    }

    #[test]
    fn stops_at_the_size_limit() {
        let big = MAX_BODY as usize + 5;
        let o = one(&format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n{}", "x".repeat(big)));
        let o = o.unwrap();
        assert!(o.body_cut && o.body_size == MAX_BODY);
    }

    #[test]
    fn redirects_only_when_asked_and_without_secrets_elsewhere() {
        let to = |url: &str| format!("HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n");
        let (port, _asked) = server(vec![to("/next")]);
        let o = fetch(&get(format!("http://127.0.0.1:{port}/"))).unwrap();
        assert_eq!((o.status_code, o.redirects.len()), (302, 0));

        let (other, asked_other) = server(vec!["HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()]);
        let (port, asked) = server(vec![to("next?a=b"), to(&format!("http://127.0.0.1:{other}/end"))]);
        let o = fetch(&Request {
            headers: vec!["Authorization: secret".into(), "X-Api-Key: secret".into()],
            data: Some("x=1".into()),
            follow: true,
            ..get(format!("http://127.0.0.1:{port}/a/b"))
        })
        .unwrap();
        assert_eq!(o.redirects.len(), 2);
        assert!(asked.recv().unwrap().starts_with("POST /a/b "));
        let second = asked.recv().unwrap();
        assert!(second.starts_with("GET /a/next?a=b ") && second.contains("secret"), "{second}");
        let third = asked_other.recv().unwrap();
        assert!(third.starts_with("GET /end ") && !third.contains("secret"), "{third}");
        assert!(report(&o).plain().contains("302"));
    }

    #[test]
    fn a_redirect_loop_ends() {
        let reply = "HTTP/1.1 301 Moved\r\nLocation: /\r\nContent-Length: 0\r\n\r\n".to_owned();
        let (port, _asked) = server(vec![reply; MAX_REDIRECTS + 1]);
        let request = Request { follow: true, ..get(format!("http://127.0.0.1:{port}/")) };
        assert!(fetch(&request).unwrap_err().to_string().contains("10 redirects"));
    }

    #[test]
    fn refuses_what_could_smuggle_a_second_request() {
        let bad = |change: fn(&mut Request)| {
            let mut r = get("http://127.0.0.1:9/".into());
            change(&mut r);
            fetch(&r).unwrap_err().to_string()
        };
        assert!(bad(|r| r.method = Some("GET / HTTP/1.1\r\nX".into())).contains("method"));
        assert!(bad(|r| r.headers = vec!["A: b\r\nC: d".into()]).contains("line break"));
        assert!(bad(|r| r.headers = vec!["Content-Length: 0".into()]).contains("itself"));
        assert!(bad(|r| r.headers = vec!["no colon".into()]).contains("Name: value"));
        assert!(bad(|r| r.url = "http://me:pw@host/".into()).contains("login"));
        assert!(bad(|r| r.url = "ftp://host/".into()).contains("http://"));
        assert!(bad(|r| r.url = "nonsense".into()).contains("web address"));
        // A line break in the address never gets out as one.
        let url = parse_url("http://host/a\r\nb c").unwrap();
        assert!(build(&url, "GET", &[], None).starts_with(b"GET /ab%20c HTTP/1.1\r\n"));
    }

    fn tls_server(names: &[&str]) -> (u16, CertificateDer<'static>) {
        let made = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
        let cert = made.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (c, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut s = StreamOwned::new(conn, c);
            read_request(&mut s);
            // Hangs up without a goodbye, as many servers do.
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\r\n\r\nhello");
            let _ = s.flush();
        });
        (port, cert)
    }

    #[test]
    fn https_with_a_trusted_certificate() {
        let (port, cert) = tls_server(&["localhost", "127.0.0.1"]);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let check = rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider()).build().unwrap();
        let o = fetch_with(&get(format!("https://127.0.0.1:{port}/")), Some(check)).unwrap();
        assert_eq!((o.status_code, o.body_size), (200, 5));
        assert_eq!(o.tls_version.as_deref(), Some("TLS 1.3"));
        let cert = o.certificate.as_ref().unwrap();
        assert!(cert.key.starts_with("ECDSA "), "{}", cert.key);
        assert_eq!(cert.names, ["localhost", "127.0.0.1"]);
        assert!(o.security_headers[0].present);
        assert!(report(&o).plain().contains(&format!("{}, TLS 1.3", cert.key)));
    }

    #[test]
    fn an_untrusted_certificate_is_refused_and_described() {
        let (port, _) = tls_server(&["somewhere.example"]);
        let e = fetch(&get(format!("https://127.0.0.1:{port}/"))).unwrap_err();
        let e = format!("{e:#}");
        assert!(e.contains("somewhere.example") && e.contains("no secure connection"), "{e}");
    }

    #[test]
    fn key_sizes() {
        assert_eq!(significant_bits(&[0, 0x80, 0]), 16);
        assert_eq!(significant_bits(&[0x7f, 0]), 15);
        assert_eq!(significant_bits(&[]), 0);
        let params = rcgen::CertificateParams::new(vec!["a.example".to_owned()]).unwrap();
        for (alg, shown) in [
            (&rcgen::PKCS_ECDSA_P256_SHA256, "ECDSA 256"),
            (&rcgen::PKCS_ECDSA_P384_SHA384, "ECDSA 384"),
            (&rcgen::PKCS_ED25519, "Ed25519"),
        ] {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = params.self_signed(&key).unwrap();
            assert_eq!(certificate(cert.der()).unwrap().key, shown);
        }
    }

    #[test]
    fn frame_ancestors_counts() {
        let head =
            |value: &str| Head { status_line: String::new(), code: 200, headers: vec![("content-security-policy".into(), value.into())] };
        let framed = |h| security(&h, false).iter().any(|c| c.header == "x-frame-options" && c.present);
        assert!(framed(head("default-src 'self'; frame-ancestors 'none'")));
        assert!(!framed(head("default-src 'self'")));
    }
}
