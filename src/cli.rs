use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::builder::styling::Styles;
use clap::{ArgGroup, Parser};
use clap_complete::Shell;

use crate::address;
use crate::name;
use crate::route::Envelope;

const AFTER: &str = "\
Exit codes:
  0  the domain in From is proven, or the records of --domain have no mistake
  1  it is not proven, or a record has a mistake
  2  wrong usage
  3  the check could not be finished

Only questions to name servers leave this machine. They hold the domains of the message
and the address of the server that handed it over.

Example:
  mailwhy message.eml";

/// Reads one received message and shows why it was not trusted, with the DNS record that fixes it
#[derive(Parser)]
#[command(name = "mailwhy", version, after_help = AFTER, styles = Styles::plain())]
#[command(group = ArgGroup::new("task").required(true).args(["file", "domain", "man", "completions"]))]
pub struct Arguments {
    /// The message as it was received (.eml), or - for standard input
    pub file: Option<PathBuf>,

    /// Show the SPF and DMARC records of a domain, without a message
    #[arg(long, value_name = "NAME", value_parser = parse_domain)]
    pub domain: Option<String>,

    /// The address that handed the message to the receiver
    #[arg(long, value_name = "ADDRESS", conflicts_with = "domain")]
    pub client: Option<IpAddr>,

    /// The name that this server gave in HELO
    #[arg(long, value_name = "NAME", conflicts_with = "domain", value_parser = parse_domain)]
    pub helo: Option<String>,

    /// The envelope sender, or <> when it was empty
    #[arg(long, value_name = "ADDRESS", conflicts_with = "domain", value_parser = parse_sender)]
    pub sender: Option<Envelope>,

    /// Let name servers see the envelope sender before the @, when an SPF record asks for it
    #[arg(long, conflicts_with = "domain")]
    pub reveal_sender: bool,

    /// Ask this name server instead of the ones of the system
    #[arg(long, value_name = "ADDRESS[:PORT]", value_parser = parse_server, conflicts_with = "dns")]
    pub server: Option<SocketAddr>,

    /// Take the DNS answers from a file and ask nothing
    #[arg(long, value_name = "FILE")]
    pub dns: Option<PathBuf>,

    /// Write the DNS answers to a new file, for --dns
    #[arg(long, value_name = "FILE", conflicts_with = "dns")]
    pub save_dns: Option<PathBuf>,

    /// Print one JSON object
    #[arg(long)]
    pub json: bool,

    /// Print the manual page
    #[arg(long, exclusive = true)]
    pub man: bool,

    /// Print a completion script
    #[arg(long, value_name = "SHELL", exclusive = true)]
    pub completions: Option<Shell>,
}

fn parse_domain(text: &str) -> Result<String, &'static str> {
    name::domain(text).ok_or("not a domain name")
}

fn parse_sender(text: &str) -> Result<Envelope, &'static str> {
    if text == "<>" {
        return Ok(Envelope::Empty);
    }
    address::one(text)
        .map(Envelope::Address)
        .ok_or("not an address")
}

fn parse_server(text: &str) -> Result<SocketAddr, &'static str> {
    const PORT: u16 = 53;
    text.parse()
        .or_else(|_| {
            text.parse()
                .map(|address: IpAddr| SocketAddr::new(address, PORT))
        })
        .map_err(|_| "not an address such as 192.0.2.53, 192.0.2.53:53 or [2001:db8::53]:53")
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_definition_holds_together() {
        Arguments::command().debug_assert();
    }

    #[test]
    fn reads_values() {
        assert_eq!(parse_server("192.0.2.1").unwrap().port(), 53);
        assert_eq!(parse_server("2001:db8::1").unwrap().port(), 53);
        assert_eq!(parse_server("127.0.0.1:5353").unwrap().port(), 5353);
        assert!(parse_server("name").is_err());
        assert!(parse_sender("<>") == Ok(Envelope::Empty));
        assert!(matches!(
            parse_sender("a@b.example"),
            Ok(Envelope::Address(_))
        ));
        assert!(parse_sender("a").is_err());
        assert_eq!(parse_domain("B.example."), Ok("b.example".into()));
        assert!(parse_domain("-").is_ok());
        assert!(parse_domain("a b").is_err());
    }
}
