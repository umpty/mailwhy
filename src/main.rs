#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};
use jiff::Timestamp;
use mailwhy::cli::Arguments;
use mailwhy::dns::live::Live;
use mailwhy::dns::recorded::{self, Recorded};
use mailwhy::dns::{Dns, Remembered};
use mailwhy::domain::Records;
use mailwhy::judge::Verdict;
use mailwhy::message::{LARGEST_MESSAGE, Message};
use mailwhy::report::{self, Options, text::clean};
use mailwhy::route::Given;

const NAME: &str = "mailwhy";
const UNFINISHED: u8 = 3;

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    match run(&arguments) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            _ = writeln!(io::stderr(), "{NAME}: {}", clean(&format!("{error:#}")));
            ExitCode::from(UNFINISHED)
        }
    }
}

fn run(arguments: &Arguments) -> Result<u8> {
    if let Some(shell) = arguments.completions {
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Arguments::command(), NAME, &mut script);
        print(&script)?;
        return Ok(0);
    }
    if arguments.man {
        let mut page = Vec::new();
        clap_mangen::Man::new(Arguments::command()).render(&mut page)?;
        print(&page)?;
        return Ok(0);
    }
    let message = arguments
        .file
        .as_deref()
        .map(|path| {
            let shown = path.display();
            let file = read(path, LARGEST_MESSAGE).with_context(|| format!("{shown}"))?;
            Message::parse(&file).with_context(|| format!("{shown}"))
        })
        .transpose()?;
    if let Some(path) = &arguments.dns {
        let shown = path.display();
        let file = read(path, recorded::LARGEST_FILE).with_context(|| format!("{shown}"))?;
        let dns = Recorded::parse(&file).with_context(|| format!("{shown}"))?;
        return answer(arguments, message.as_ref(), &Remembered::new(dns));
    }
    let dns = Remembered::new(Live::new(arguments.server)?);
    let Some(path) = &arguments.save_dns else {
        return answer(arguments, message.as_ref(), &dns);
    };
    let shown = path.display();
    let mut file = File::create_new(path).with_context(|| format!("{shown}"))?;
    let code = answer(arguments, message.as_ref(), &dns)?;
    file.write_all(dns.record().as_bytes())
        .with_context(|| format!("{shown}"))?;
    Ok(code)
}

fn answer(arguments: &Arguments, message: Option<&Message>, dns: &dyn Dns) -> Result<u8> {
    let (verdict, text) = if let Some(message) = message {
        let options = Options {
            given: Given {
                client: arguments.client.map(|client| client.to_canonical()),
                helo: arguments.helo.clone(),
                sender: arguments.sender.clone(),
            },
            reveal: arguments.reveal_sender,
            now: Timestamp::now(),
        };
        let report = report::report(message, &options, dns);
        let text = if arguments.json {
            report::json::render(&report)
        } else {
            report::text::render(&report)
        };
        (report.verdict, text)
    } else {
        let records = Records::look_up(arguments.domain.as_deref().unwrap_or_default(), dns);
        let text = if arguments.json {
            records.json()
        } else {
            records.text()
        };
        (records.verdict(), text)
    };
    print(text.as_bytes())?;
    Ok(match verdict {
        Verdict::Pass => 0,
        Verdict::Fail => 1,
        Verdict::Unknown => UNFINISHED,
    })
}

/// Reads a file, or standard input for `-`, and stops when it is larger than it may be.
fn read(path: &Path, most: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = most as u64 + 1;
    if path == Path::new("-") {
        io::stdin().lock().take(limit).read_to_end(&mut bytes)?;
    } else {
        let file = File::open(path)?;
        if file.metadata()?.is_dir() {
            bail!("this is a directory");
        }
        file.take(limit).read_to_end(&mut bytes)?;
    }
    Ok(bytes)
}

/// Writes everything at once. A reader that went away has seen enough.
fn print(text: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text).and_then(|()| out.flush()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}
