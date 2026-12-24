# Changelog

## [1.1.0] - 2026-12-24

**If you use `sweep` from 1.0.0, please update.** It went by folder names alone, so it could offer, and with `-y` delete, a folder of your own called `build`, `dist`, `target` or `.cache`.

### Fixed

- `sweep` only offers a folder when files in it or next to it prove that a tool made it, never one with files that git tracks, and checks again right before deleting. It also counted nested folders twice, stopped at the first folder it could not read, took a mistyped `--min-size` as 0, and reported success when a deletion failed.
- `convert` printed a banner around the result, so `> file` gave a broken file. It now prints only the converted file.
- `convert -o` replaced existing files without asking. It now needs `--force`.
- `convert` turned TOML dates into an internal structure, lost values whose names clash in `.env`, and wrote `.env` values with spaces, `#` or line breaks unquoted. What a format cannot hold is now an error that names the place.
- `env` showed passwords in proxy addresses. It guessed whether a file is ignored by git; now it asks git. RSA key sizes are read from the key instead of estimated.
- `doctor` said npm was missing on Windows.
- `ports` found nothing on Windows in languages other than English, and showed only one program when several share a port number.
- `http` sent the wrong `Host` for ports other than 80 and 443, did not understand IPv6 addresses with a port, counted chunked bodies wrong, took a cut-off answer as complete, and gave wrong key sizes for certificates.
- The dashboard contacted httpbin.org when you moved past the HTTP tab, and froze while working.
- Text from servers and file names can no longer send control codes to your terminal.

### Added

- `http -L` follows redirects, without passing your headers on to other sites. The certificate, redirects and protective headers, until now only in the dashboard, are in the normal output and in the JSON.
- `doctor --need git,node` fails when one of these is missing.
- `env git` and `env ssh`. `ports` marks what other computers may reach.
- Downloads for Linux and macOS on ARM, a Linux build that runs on any distribution, checksums, and installers.

### Changed

- Exit codes: 0 fine, 1 found something, 2 could not do it. Errors used to give 1.
- `doctor`: a tool that is not installed has the status `missing` and is no failure, unless you name it with `--need`.
- `http`: `-d` without `-X` sends a POST. Times in the JSON have a decimal. The letter grade for headers is gone: it asked for a header that browsers have dropped, and a grade says little about how safe a site is.
- `ports --scan-range` uses the system's list instead of knocking on every port, so it takes a moment instead of minutes, and lists open ports only.
- `ports --json`: `pid` and `process` are `null` when not visible.
- `env`: an unknown section is an error. With a section, the JSON holds only that section.
- `sweep` no longer offers `.cache`. `--json` cannot be combined with `-y`.
- The libraries for YAML and secure connections were abandoned or had known flaws, and are replaced. Needs Rust 1.89 to build.

## [1.0.0] - 2025-07-26

### Added

- **Shared utilities module** (`utils.rs`) — `format_size()` and `safe_truncate()` centralized
  from duplicated implementations across modules
- **Parallel doctor checks** — All 7 health checks now run concurrently via `std::thread::scope`
  for faster startup diagnostics

### Changed

- **Version bump** — `0.1.0` → `1.0.0` for first public release
- **serde_yaml → serde_yml** — Migrated from deprecated `serde_yaml 0.9` to `serde_yml 0.0.12`
- **Dynamic version strings** — All hardcoded `v0.1.0` references replaced with
  `env!("CARGO_PKG_VERSION")` for automatic version tracking
- **TOML round-trip fidelity** — Convert now uses `serde_json::to_value()` intermediate
  to preserve key ordering and avoid double-serialization artifacts
- **Clone derives** — Added `Clone` to `ArtifactEntry` and `ScanResult` structs in sweep module

### Fixed

- **Eliminated `process::exit(1)`** — Doctor and ports modules now return proper
  `Err(DevPulseError)` instead of hard-exiting, enabling clean error propagation
- **HTTP CRLF injection** — `build_request()` now validates all header values for
  `\r` and `\n` characters, returning `InvalidHeader` error on injection attempts
- **TCP timeout safety** — Added 30s read and 10s write timeouts to all TCP connections
  to prevent indefinite hangs on unresponsive hosts
- **HTTP body size cap** — Response body reads capped at 10 MB (`MAX_BODY_SIZE`) to
  prevent out-of-memory on large responses
- **UTF-8 safe truncation** — Replaced unsafe byte slicing in ports and TUI modules
  with `safe_truncate()` that respects character boundaries
- **PATH duplicate detection** — Windows now uses case-insensitive comparison
  (`eq_ignore_ascii_case`) for PATH duplicate detection via `#[cfg(windows)]`
- **dotenv edge cases** — Single-character values no longer panic on quote detection
  (added `val.len() >= 2` guard before quote stripping)

### Security

- Zero `unsafe` code throughout codebase
- All error paths use `thiserror` — no unwrap/panic in production paths
- CRLF injection prevention in HTTP headers
- TCP timeouts prevent resource exhaustion
- Body size limits prevent OOM attacks

---

## [0.1.0] - 2025-07-25

### Added

- **Config Format Converter** — New `convert` subcommand: converts between JSON, YAML,
  TOML, and .env formats with auto-detection from file extension, `--from` override,
  and optional `-o` file output
- **Dot-flattening** — Nested structures are dot-flattened for .env output
  (`database.host=localhost` ↔ `{"database": {"host": "localhost"}}`) and
  unflattened when reading .env files
- **TUI Convert screen** — Two-field input form (file path + target format) with
  Tab switching between fields, integrated as tool #6 in the dashboard
- **Interactive TUI Dashboard** — ratatui-based terminal UI with branded header,
  arrow-key menu, and live result rendering for all 5 diagnostic tools
- **Doctor** — Health checker for Git, Node.js, Rust, Python, Docker, disk space, SSH
- **Ports** — Cross-platform listening port inspector (Windows netstat, Linux ss, macOS lsof)
  with 36+ service hints and PID/process name resolution
- **Parallel Network Scan** — rayon-powered parallel TCP connect scanner for 16 common
  development ports on localhost with latency measurement
- **Banner Grabbing** — Protocol-specific probes for open ports: HTTP HEAD → Server header,
  Redis PING → PONG, generic initial banner read
- **Port Range Scanning** — `--scan-range START-END` CLI flag for custom port range scanning
- **Env** — PATH analyzer with duplicate/missing detection, dev tool variables, proxy,
  CI detection, and .env file scanner with sensitive key warnings
- **Git Config Audit** — Reads 7 global Git configuration keys (user.name, user.email,
  commit.gpgsign, core.editor, core.autocrlf, credential.helper, init.defaultBranch)
  with warnings for missing identity, unsigned commits, and no credential helper
- **SSH Key Audit** — Scans ~/.ssh/*.pub for key type (RSA/ED25519/ECDSA/DSA), estimated
  bit strength, age in days, and warnings on weak keys (RSA < 3072), old keys (> 2 years),
  and deprecated algorithms (DSA)
- **Sweep** — Build artifact scanner for node_modules, target, __pycache__, .next, dist, etc.
  with human-readable sizes and reclaimable space totals
- **HTTP** — Request timing with DNS, TCP, TLS, TTFB, and transfer breakdown plus
  cumulative waterfall and response header display
- **Security Header Audit** — Checks 8 critical HTTP security headers (HSTS, CSP,
  X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
  X-XSS-Protection, COOP) with weighted A-F grading
- **TLS Certificate Inspection** — x509-parser powered certificate analysis showing subject,
  issuer, validity dates, days until expiry, key algorithm & size, and SANs
- **Redirect Chain Tracing** — Follows HTTP redirects (301/302/303/307/308) up to 10 hops,
  recording status code, URL, and timing for each hop
- **Help** — Full keyboard reference accessible via F1 or ? from any screen
- **TUI Navigation** — Tab/Shift+Tab to cycle tools, number keys 1-7 from any screen,
  r to re-run current tool, scroll position indicator in status bar
- **CLI Mode** — All tools available as 6 subcommands with `--json` structured output
- **Shell Completions** — `devpulse completions bash|zsh|fish|powershell`
- **Cross-platform** — Windows, Linux, macOS with platform-specific adapters
- **CI/CD** — GitHub Actions workflow with lint, test, and release builds for all 3 platforms
- **Zero async** — Fully synchronous, single-binary, no runtime dependencies
