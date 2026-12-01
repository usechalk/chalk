//! `chalk` as a process: its exit statuses, and `serve` from start to a
//! graceful stop, checked against `ServeLifecycle`. The unit tests check the
//! pieces; this checks the binary that ships.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

fn chalk() -> Command {
    Command::new(env!("CARGO_BIN_EXE_chalk"))
}

/// `ExitCodes[outcome]` from the spec.
fn exit_code(outcome: &str) -> i32 {
    let spec = chalk_formal::Spec::load("ServeLifecycle");
    match spec.mapping("ExitCodes").get(outcome) {
        Some(chalk_formal::Value::Int(code)) => i32::try_from(*code).unwrap(),
        other => panic!("ExitCodes has no integer for {outcome}: {other:?}"),
    }
}

fn wait_with_timeout(child: &mut Child, limit: Duration) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            panic!("chalk did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_missing_config_exits_with_the_error_status() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent.toml");
    for command in ["status", "serve"] {
        let out = chalk()
            .args(["--config", missing.to_str().unwrap(), command])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit_code("error")),
            "`chalk {command}` without its config"
        );
    }
}

/// A free local port (racy in principle; fine for a test).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn init(dir: &Path) {
    let status = chalk()
        .args(["init", "--data-dir", dir.to_str().unwrap()])
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "chalk init failed");
}

fn serve(dir: &Path, port: u16) -> Child {
    let log = std::fs::File::create(dir.join("serve.log")).unwrap();
    chalk()
        .args([
            "--config",
            dir.join("chalk.toml").to_str().unwrap(),
            "serve",
            "--port",
            &port.to_string(),
        ])
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap()
}

fn sigterm(child: &Child) {
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn get_health(port: u16) -> Option<String> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    response.lines().next().map(str::to_owned)
}

/// Started, serving, then stopped the way `docker stop` stops it: the
/// process drains and exits 0. SIGTERM used to be ignored by `chalk` as
/// PID 1, ending every stop in SIGKILL.
#[cfg(unix)]
#[test]
fn serve_answers_then_exits_cleanly_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let port = free_port();
    let mut child = serve(dir.path(), port);

    let start = Instant::now();
    let status_line = loop {
        if let Some(line) = get_health(port) {
            break line;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let log = std::fs::read_to_string(dir.path().join("serve.log")).unwrap_or_default();
            panic!("serve exited during startup ({status}):\n{log}");
        }
        assert!(
            start.elapsed() < Duration::from_secs(180),
            "serve never listened"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status_line.contains("200"), "{status_line}");

    sigterm(&child);
    let status = wait_with_timeout(&mut child, Duration::from_secs(30));
    assert_eq!(status.code(), Some(exit_code("ok")), "{status}");
}

/// A stop request during startup (migrations, wiring) ends the process
/// cleanly too. The handler used to be installed only after the listener
/// bound: before that, SIGTERM killed the process outright, or as PID 1 was
/// ignored and the server came up anyway.
#[cfg(unix)]
#[test]
fn a_stop_signal_during_startup_still_exits_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let mut child = serve(dir.path(), free_port());
    std::thread::sleep(Duration::from_millis(300));
    sigterm(&child);
    let status = wait_with_timeout(&mut child, Duration::from_secs(60));
    assert_eq!(status.code(), Some(exit_code("ok")), "{status}");
}
