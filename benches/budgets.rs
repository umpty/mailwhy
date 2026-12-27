//! Measures the budgets of `docs/brief.md` and fails when one is exceeded.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_mailwhy");
const STARTS: usize = 200;
const ROUNDS: usize = 11;
const BODY: usize = 25_000_000;
const LINE: &str = "a line of a large attachment that goes on and on until the mail is full
";
const MAX_START: Duration = Duration::from_millis(50);
const MAX_LARGE: Duration = Duration::from_millis(500);
const MAX_RESIDENT_MIB: u64 = 150;

fn main() -> ExitCode {
    match measure() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(_) => ExitCode::FAILURE,
    }
}

/// Returns whether every budget is met.
fn measure() -> io::Result<bool> {
    let messages = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/messages");
    let directory = tempfile::tempdir()?;
    let large = directory.path().join("large.eml");
    let mut message = fs::read_to_string(messages.join("own.eml"))?;
    while message.len() < BODY {
        message.push_str(LINE);
    }
    fs::write(&large, &message)?;
    let names = messages.join("names.dns").display().to_string();
    let large = [large.display().to_string(), "--dns".to_owned(), names];
    let large: Vec<&str> = large.iter().map(String::as_str).collect();

    let start = times(STARTS, &["--version"])[STARTS * 99 / 100];
    let whole = times(ROUNDS, &large);
    let resident = resident_mib(&large);
    let mut out = io::stdout().lock();
    writeln!(out, "start, 99th percentile of {STARTS}: {start:?}")?;
    writeln!(
        out,
        "a message of 25 MB, median of {ROUNDS}: {:?} ({:?} to {:?})",
        whole[ROUNDS / 2],
        whole[0],
        whole[ROUNDS - 1]
    )?;
    writeln!(out, "resident memory for it: {resident:?} MiB")?;
    let within = start < MAX_START
        && whole[ROUNDS / 2] < MAX_LARGE
        && resident.is_some_and(|mib| mib < MAX_RESIDENT_MIB);
    writeln!(
        out,
        "{}",
        if within {
            "within budget"
        } else {
            "OVER BUDGET"
        }
    )?;
    Ok(within)
}

/// The times of several runs, the shortest first.
fn times(rounds: usize, arguments: &[&str]) -> Vec<Duration> {
    let mut times: Vec<Duration> = (0..rounds)
        .map(|_| {
            let start = Instant::now();
            Command::new(BINARY)
                .args(arguments)
                .stdout(Stdio::null())
                .status()
                .expect("the program starts");
            start.elapsed()
        })
        .collect();
    times.sort();
    times
}

/// The most memory that a run held, as the `time` program of the system reports it.
fn resident_mib(arguments: &[&str]) -> Option<u64> {
    let (option, unit) = if cfg!(target_os = "macos") {
        ("-l", 1 << 20)
    } else {
        ("-v", 1 << 10)
    };
    let output = Command::new("/usr/bin/time")
        .arg(option)
        .arg(BINARY)
        .args(arguments)
        .output()
        .ok()?;
    let report = String::from_utf8_lossy(&output.stderr).into_owned();
    let line = report
        .lines()
        .find(|line| line.to_lowercase().contains("maximum resident"))?;
    let number = line
        .split(|character: char| !character.is_ascii_digit())
        .find(|word| !word.is_empty())?;
    Some(number.parse::<u64>().ok()? / unit)
}
