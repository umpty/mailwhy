use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
// The resolver asks for a version of this crate that needs an operating system of its own. Asking
// for the usual one here lets it link on Linux.
use once_cell as _;
use thiserror::Error;
use tokio::runtime::Runtime;

use super::{Answer, Dns, Failure, Kind, Value};

const PATIENCE: Duration = Duration::from_secs(3);
const ATTEMPTS: usize = 2;

#[derive(Debug, Error)]
#[error("the name servers of this system cannot be read: {0}. Name one with --server")]
pub struct NoServers(String);

/// Asks name servers over the network. Only names leave the machine.
pub struct Live {
    runtime: Runtime,
    resolver: TokioResolver,
}

impl Live {
    /// Uses the given name server, or else the ones of the system.
    pub fn new(server: Option<SocketAddr>) -> Result<Self, NoServers> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| NoServers(error.to_string()))?;
        let mut builder = match server {
            Some(server) => {
                let mut config = NameServerConfig::udp_and_tcp(server.ip());
                for connection in &mut config.connections {
                    connection.port = server.port();
                }
                let config = ResolverConfig::from_name_servers(vec![config]);
                Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            }
            None => Resolver::builder_tokio().map_err(|error| NoServers(error.to_string()))?,
        };
        set(builder.options_mut());
        let resolver = builder
            .build()
            .map_err(|error| NoServers(error.to_string()))?;
        Ok(Self { runtime, resolver })
    }
}

fn set(options: &mut ResolverOpts) {
    options.timeout = PATIENCE;
    options.attempts = ATTEMPTS;
    options.use_hosts_file = ResolveHosts::Never;
    options.cache_size = 0;
}

impl Dns for Live {
    fn ask(&self, name: &str, kind: Kind) -> Answer {
        let Ok(mut full) = Name::from_labels(name.split('.').map(str::as_bytes)) else {
            return Answer::NoName;
        };
        full.set_fqdn(true);
        let kind = match kind {
            Kind::Text => RecordType::TXT,
            Kind::Four => RecordType::A,
            Kind::Six => RecordType::AAAA,
            Kind::Exchange => RecordType::MX,
            Kind::Pointer => RecordType::PTR,
            Kind::Alias => RecordType::CNAME,
        };
        match self.runtime.block_on(self.resolver.lookup(full, kind)) {
            Ok(lookup) => {
                let values: Vec<Value> = lookup
                    .answers()
                    .iter()
                    .filter(|record| record.record_type() == kind)
                    .filter_map(|record| value(&record.data))
                    .collect();
                if values.is_empty() {
                    Answer::NoData
                } else {
                    Answer::Found(values)
                }
            }
            Err(error) => failed(&error),
        }
    }
}

fn value(data: &RData) -> Option<Value> {
    Some(match data {
        RData::TXT(text) => Value::Text(text.txt_data.concat()),
        RData::A(address) => Value::Address(IpAddr::V4(address.0)),
        RData::AAAA(address) => Value::Address(IpAddr::V6(address.0)),
        RData::MX(exchange) => Value::Exchange(exchange.preference, plain(&exchange.exchange)),
        RData::PTR(name) => Value::Name(plain(&name.0)),
        RData::CNAME(name) => Value::Name(plain(&name.0)),
        _ => return None,
    })
}

fn plain(name: &Name) -> String {
    let text = name.to_ascii().to_ascii_lowercase();
    text.strip_suffix('.').unwrap_or(&text).to_owned()
}

fn failed(error: &NetError) -> Answer {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(none)) => match none.response_code {
            ResponseCode::NXDomain => Answer::NoName,
            ResponseCode::NoError => Answer::NoData,
            code => Answer::Failed(Failure::Refused(format!("{code:?}"))),
        },
        NetError::Dns(DnsError::ResponseCode(code)) => {
            Answer::Failed(Failure::Refused(format!("{code:?}")))
        }
        _ => Answer::Failed(Failure::Silence),
    }
}
