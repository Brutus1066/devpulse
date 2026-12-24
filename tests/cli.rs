//! Runs the built program the way people do.

use std::fs;
use std::net::TcpListener;
use std::process::{Command, Output};

fn devpulse(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_devpulse"))
        .args(args)
        .env_remove("NO_COLOR")
        .env("HTTP_PROXY", "http://me:hunter2@proxy.example:1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn json(args: &[&str]) -> serde_json::Value {
    let out = devpulse(args);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}\n{}", text(&out.stderr)))
}

#[test]
fn help_without_a_terminal() {
    let out = devpulse(&[]);
    assert!(out.status.success() && text(&out.stdout).contains("Usage: devpulse"));
    assert_eq!(devpulse(&["tui"]).status.code(), Some(2));
    assert_eq!(devpulse(&["env", "nonsense"]).status.code(), Some(2));
}

#[test]
fn every_report_has_json() {
    assert!(json(&["doctor", "--json"]).as_array().unwrap().len() == 7);
    assert!(json(&["ports", "--json"]).is_array());
    let env = json(&["--json", "env"]);
    for key in ["path_entries", "path_issues", "dev_vars", "proxy_vars", "dotenv_files", "git_config", "ssh_keys"] {
        assert!(!env[key].is_null(), "{key}");
    }
    assert!(!env.to_string().contains("hunter2"));
    assert_eq!(env["proxy_vars"]["HTTP_PROXY"], "http://***@proxy.example:1");
}

#[test]
fn colours_only_when_wanted() {
    let codes = |args| text(&devpulse(args).stdout).contains('\x1b');
    assert!(!codes(&["env", "proxy"]));
    assert!(codes(&["env", "proxy", "--color", "always"]));
}

#[test]
fn ports_answers_with_its_exit_code() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    let out = devpulse(&["ports", &port]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains(&port));
    let range = format!("{port}-{port}");
    assert_eq!(json(&["ports", "--json", "--scan-range", &range]).as_array().unwrap().len(), 1);
    drop(server);
    assert_eq!(devpulse(&["ports", &port]).status.code(), Some(1));
}

#[test]
fn sweep_lists_and_keeps_everything_without_a_terminal() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("p");
    fs::create_dir_all(project.join("target")).unwrap();
    fs::write(project.join("Cargo.toml"), "").unwrap();
    fs::write(project.join("target/CACHEDIR.TAG"), "x").unwrap();
    let path = tmp.path().to_str().unwrap();
    let found = json(&["sweep", path, "--min-size", "0", "--json"]);
    assert_eq!(found["count"], 1);
    assert_eq!(found["total_bytes"], 1);
    let out = devpulse(&["sweep", path, "--min-size", "0"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!text(&out.stdout).contains("Delete") && project.join("target/CACHEDIR.TAG").exists());
    assert_eq!(devpulse(&["sweep", path, "--min-size", "lots"]).status.code(), Some(2));
    assert_eq!(devpulse(&["sweep", &format!("{path}/gone")]).status.code(), Some(2));
}

#[test]
fn convert_prints_only_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    let file = |name: &str| tmp.path().join(name).to_str().unwrap().to_owned();
    fs::write(file("a.yaml"), "name: x\nport: 80\n").unwrap();
    let out = devpulse(&["convert", &file("a.yaml"), "--to", "toml"]);
    assert_eq!(text(&out.stdout), "name = \"x\"\nport = 80\n");

    let to_file = ["convert", &file("a.yaml"), "--to", "json", "-o", &file("a.json")];
    assert_eq!(devpulse(&to_file).status.code(), Some(0));
    fs::write(file("a.json"), "mine").unwrap();
    let again = devpulse(&to_file);
    assert_eq!(again.status.code(), Some(2));
    assert!(text(&again.stderr).contains("--force"));
    assert_eq!(fs::read_to_string(file("a.json")).unwrap(), "mine");
}

#[test]
fn http_errors_are_plain() {
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let out = devpulse(&["http", &format!("http://127.0.0.1:{free}/")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).starts_with("error: cannot connect to 127.0.0.1"), "{}", text(&out.stderr));
}

#[test]
fn completions() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        assert!(text(&devpulse(&["completions", shell]).stdout).contains("sweep"), "{shell}");
    }
}
