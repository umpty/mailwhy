use std::net::IpAddr;

use jiff::Timestamp;

use crate::address::{self, Address};
use crate::claims::{self, Claims};
use crate::message::Message;
use crate::name;
use crate::received::Hop;

/// What the user knows better than the message.
#[derive(Clone, Default)]
pub struct Given {
    pub client: Option<IpAddr>,
    pub helo: Option<String>,
    pub sender: Option<Envelope>,
}

/// The sender on the envelope, to which a failed delivery goes back.
#[derive(Clone, PartialEq, Eq)]
pub enum Envelope {
    Address(Address),
    /// `<>`, as in a report about a failed delivery.
    Empty,
}

/// The step at which the message went from the sender to the receiver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Border {
    pub client: Option<IpAddr>,
    /// The name of the client that the receiver found.
    pub host: Option<String>,
    pub helo: Option<String>,
    /// The server that is believed about all this.
    pub by: Option<String>,
    pub arrived: Option<Timestamp>,
    /// The client was named by the user.
    pub given: bool,
    /// Servers of the receiver itself that were passed over.
    pub inside: usize,
}

pub struct Route {
    pub border: Border,
    pub envelope: Option<Envelope>,
    /// What the receiver said about its own checks.
    pub claims: Option<Claims>,
    /// There are more fields like that, from others.
    pub not_believed: bool,
    /// Addresses from before the border. Anybody can have written them.
    pub earlier: Vec<IpAddr>,
}

/// Finds out who handed the message to the receiver. Only the fields that the receiver wrote
/// itself are believed, which are the ones on top.
pub fn find(message: &Message, given: &Given) -> Route {
    let hops: Vec<(usize, Hop)> = message
        .fields
        .iter()
        .enumerate()
        .filter(|(_, field)| field.is("Received"))
        .map(|(index, field)| (index, Hop::parse(&field.text())))
        .collect();
    let at = border(message, &hops);
    let hop = at.map(|at| &hops[at].1);
    let by = hop
        .and_then(|hop| hop.by.clone())
        .or_else(|| hops.iter().find_map(|(_, hop)| hop.by.clone()));
    let mut border = Border {
        client: hop.and_then(|hop| hop.address),
        host: hop.and_then(|hop| hop.host.clone()),
        helo: hop.and_then(|hop| hop.helo.clone()),
        by,
        arrived: hop
            .and_then(|hop| hop.date)
            .or_else(|| hops.iter().find_map(|(_, hop)| hop.date)),
        given: given.client.is_some(),
        inside: at.unwrap_or(0),
    };
    if let Some(client) = given.client
        && border.client != Some(client)
    {
        border.client = Some(client);
        border.host = None;
        border.helo = None;
    }
    if given.helo.is_some() {
        border.helo.clone_from(&given.helo);
    }
    let earlier = hops
        .iter()
        .skip(at.map_or(0, |at| at + 1))
        .filter_map(|(_, hop)| hop.address)
        .filter(|&address| name::is_public(address) && Some(address) != border.client)
        .collect();
    let end = at.map_or(0, |at| hops[at].0);
    let claims = claims(message, end, border.by.as_deref());
    let written = message.all("Authentication-Results").count();
    let above = message
        .fields
        .iter()
        .take(end)
        .filter(|field| field.is("Authentication-Results"));
    let own = above.count().max(usize::from(claims.is_some()));
    Route {
        claims,
        not_believed: written > own,
        envelope: given.sender.clone().or_else(|| envelope(message, end)),
        border,
        earlier,
    }
}

/// The hop where the message came in from outside.
fn border(message: &Message, hops: &[(usize, Hop)]) -> Option<usize> {
    let mut last_inside = None;
    let mut candidate = None;
    let mut guessed = false;
    for (at, (_, hop)) in hops.iter().enumerate() {
        let Some(address) = hop.address.filter(|&address| name::is_public(address)) else {
            continue;
        };
        if hop.signed_in && last_inside.is_some() {
            break;
        }
        match stays_inside(hop) {
            Inside::No => {
                candidate = Some((at, address));
                break;
            }
            Inside::ByFoundName => last_inside = Some((at, address)),
            Inside::ByOwnWord => {
                last_inside = Some((at, address));
                guessed = true;
            }
        }
    }
    let candidate = candidate.or(last_inside);
    // The receiver may have written down which address it checked. That settles which of its own
    // hops is the one, and never points at a hop below them.
    let limit = candidate.map_or(0, |(at, _)| at);
    let end = hops.get(limit).map_or(0, |(index, _)| *index);
    let settled = noted(message, end).and_then(|noted| {
        hops.iter()
            .take(limit + 1)
            .position(|(_, hop)| hop.address == Some(noted))
    });
    match settled {
        Some(at) => Some(at),
        None if guessed => None,
        None => candidate.map(|(at, _)| at),
    }
}

/// Providers that receive mail under several domains of their own.
const TOGETHER: [&[&str]; 3] = [
    &["outlook.com", "office365.com", "microsoft.com"],
    &["google.com", "gmail.com", "googlemail.com"],
    &["yahoo.com", "yahoodns.net", "aol.com"],
];

fn same_receiver(one: &str, other: &str) -> bool {
    let (one, other) = (name::registered(one), name::registered(other));
    one == other
        || TOGETHER
            .iter()
            .any(|names| names.contains(&one.as_str()) && names.contains(&other.as_str()))
}

enum Inside {
    No,
    /// The receiver looked up the name of the address, and it is one of its own.
    ByFoundName,
    /// The other side only said so itself.
    ByOwnWord,
}

fn stays_inside(hop: &Hop) -> Inside {
    let Some(by) = &hop.by else {
        return Inside::No;
    };
    match (&hop.host, &hop.helo) {
        (Some(host), _) if same_receiver(host, by) => Inside::ByFoundName,
        (None, Some(helo)) if same_receiver(helo, by) => Inside::ByOwnWord,
        _ => Inside::No,
    }
}

/// The address in the topmost note about SPF, when it is above the end of the trusted part or
/// directly below it, where some servers put it.
fn noted(message: &Message, end: usize) -> Option<IpAddr> {
    message
        .fields
        .iter()
        .enumerate()
        .take_while(|(index, field)| *index <= end || is_trace(field))
        .filter(|(_, field)| field.is("Received-SPF") || field.is("Authentication-Results"))
        .find_map(|(_, field)| claims::address(&field.text()))
}

fn is_trace(field: &crate::message::Field) -> bool {
    ["Received-SPF", "Authentication-Results", "Return-Path"]
        .iter()
        .any(|name| field.is(name))
}

fn claims(message: &Message, end: usize, by: Option<&str>) -> Option<Claims> {
    let written_by_receiver = |claims: &Claims| {
        by.zip(claims.server.as_deref())
            .is_some_and(|(by, server)| same_receiver(by, server))
    };
    message
        .fields
        .iter()
        .enumerate()
        .take_while(|(index, field)| *index <= end || is_trace(field))
        .filter(|(_, field)| field.is("Authentication-Results"))
        .map(|(index, field)| (index, Claims::parse(field)))
        .find(|(index, claims)| {
            !claims.results.is_empty() && (*index < end || written_by_receiver(claims))
        })
        .map(|(_, claims)| claims)
}

/// The envelope sender as the receiver wrote it down on delivery.
fn envelope(message: &Message, end: usize) -> Option<Envelope> {
    let field = message
        .fields
        .iter()
        .enumerate()
        .take_while(|(index, field)| *index <= end || is_trace(field))
        .find(|(_, field)| field.is("Return-Path"))
        .map(|(_, field)| field)?;
    let text = field.text();
    if text.trim() == "<>" {
        return Some(Envelope::Empty);
    }
    address::one(&text).map(Envelope::Address)
}

#[cfg(test)]
mod tests;
