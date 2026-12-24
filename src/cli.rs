//! The command line.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use clap_complete::Shell;

use crate::{convert, doctor, env, ports, sweep};

/// Checks your dev machine. Without a command it opens a dashboard.
///
/// Exit codes: 0 fine, 1 found something (a failed check, or nothing on the port you
/// asked about), 2 could not do it.
#[derive(Parser, Debug)]
#[command(name = "devpulse", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Print JSON for scripts
    #[arg(long, global = true)]
    pub json: bool,

    /// Colours; NO_COLOR is respected
    #[arg(long, global = true, value_name = "WHEN", default_value = "auto")]
    pub color: clap::ColorChoice,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Check Git, Node.js, Rust, Python, Docker, disk space and SSH keys
    Doctor {
        /// Fail when one of these is not installed, such as git,node
        #[arg(long, value_delimiter = ',', value_name = "TOOLS")]
        need: Vec<doctor::Tool>,
    },

    /// Show which programs listen on which TCP ports
    Ports {
        /// Only this port; exits with 1 when nothing listens on it
        #[arg(value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,

        /// Only ports in this range, and connect to each to see what answers
        #[arg(long, value_name = "FIRST-LAST", value_parser = ports::parse_range, conflicts_with = "port")]
        scan_range: Option<(u16, u16)>,
    },

    /// Show PATH, developer variables, proxy, .env files, git settings and SSH keys
    Env {
        /// Only this section
        section: Option<env::Section>,
    },

    /// Find build leftovers that can be made again, and delete the ones you pick
    #[command(long_about = "Find build leftovers that can be made again, and delete the ones \
        you pick.\n\nA folder is only offered when files in it or next to it show which tool \
        made it, such as Cargo.toml next to target. Folders with files that git tracks are \
        never offered. Nothing is deleted until you choose.")]
    Sweep {
        /// Where to look
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Delete everything offered without asking
        #[arg(short, long, conflicts_with = "json")]
        yes: bool,

        /// Leave out smaller ones, such as 500K or 2G
        #[arg(long, value_name = "SIZE", default_value = "1M", value_parser = sweep::parse_size)]
        min_size: u64,
    },

    /// Time one HTTP request, step by step
    Http {
        /// Address, with http:// or https://
        url: String,

        /// GET, or POST with --data, unless you say otherwise
        #[arg(short = 'X', long)]
        method: Option<String>,

        /// Send a header, such as 'Accept: text/html' (repeatable)
        #[arg(short = 'H', long = "header", value_name = "HEADER")]
        headers: Vec<String>,

        /// Send this as the body
        #[arg(short, long)]
        data: Option<String>,

        /// Follow redirects
        #[arg(short = 'L', long)]
        follow: bool,
    },

    /// Convert a config file between JSON, YAML, TOML and .env
    Convert {
        input: PathBuf,

        /// Format to make
        #[arg(long)]
        to: convert::Format,

        /// Format of the input, when its name does not say
        #[arg(long)]
        from: Option<convert::Format>,

        /// Write to a new file instead of the terminal
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Replace the output file when it exists
        #[arg(long, requires = "output")]
        force: bool,
    },

    /// Open the dashboard
    Tui,

    /// Print completions for your shell
    Completions { shell: Shell },
}
