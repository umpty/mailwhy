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
    /// Steps between servers of the receiver itself that were passed over.
    pub inside: usize,
    /// Addresses that may be the client, when it is not certain which one is. Anybody can have
    /// written all but the first.
    pub candidates: Vec<IpAddr>,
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
    let first = first_from_outside(message, &hops);
    let given_at = given
        .client
        .and_then(|client| hops.iter().position(|(_, hop)| hop.address == Some(client)));
    let at = given_at.or(first.map(|(at, _)| at));
    let certain = given_at.is_some() || first.is_some_and(|(_, certain)| certain);
    let hop = at.map(|at| &hops[at].1);
    let known = hop.filter(|_| certain);
    let public = |at: usize| {
        let mut found: Vec<IpAddr> = hops
            .iter()
            .skip(at)
            .filter_map(|(_, hop)| hop.address)
            .filter(|&address| name::is_public(address))
            .collect();
        let mut seen = Vec::new();
        found.retain(|address| {
            !seen.contains(address) && {
                seen.push(*address);
                true
            }
        });
        found
    };
    let mut border = Border {
        client: known.and_then(|hop| hop.address),
        host: known.and_then(|hop| hop.host.clone()),
        helo: known.and_then(|hop| hop.helo.clone()),
        by: hop.and_then(|hop| hop.by.clone()),
        arrived: hop
            .and_then(|hop| hop.date)
            .or_else(|| hops.iter().find_map(|(_, hop)| hop.date)),
        given: given.client.is_some(),
        inside: at.unwrap_or(0),
        candidates: match at {
            Some(at) if !certain && given.client.is_none() => public(at),
            _ => Vec::new(),
        },
    };
    if given_at.is_none() && given.client.is_some() {
        border.client = given.client;
        border.host = None;
        border.helo = None;
    }
    if given.helo.is_some() {
        border.helo.clone_from(&given.helo);
    }
    let mut earlier = public(at.map_or(0, |at| at + 1));
    earlier.retain(|&address| Some(address) != border.client);
    let end = at.map_or(0, |at| hops[at].0);
    let claims = claims(message, end, border.by.as_deref().filter(|_| certain));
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

/// The first step that can be the one from outside, and whether it certainly is.
///
/// Everything above it was written by the receiver. Everything below it was written by the
/// client when it is the one, so nothing below it is ever a reason to pass it over. Only what the
/// client cannot choose tells that a step stays inside.
fn first_from_outside(message: &Message, hops: &[(usize, Hop)]) -> Option<(usize, bool)> {
    let mut inside_microsoft = false;
    for (at, (index, hop)) in hops.iter().enumerate() {
        if !hop.handed || hop.delivered {
            continue;
        }
        if is_inside_microsoft(hop) {
            inside_microsoft = true;
            continue;
        }
        let Some(address) = hop.address.filter(|&address| name::is_public(address)) else {
            return Some((at, false));
        };
        // A note that names this very client tells that it is the one: had the client written
        // the note itself, it would still be true.
        let noted = noted(message, *index) == Some(address);
        let alone = at + 1 == hops.len();
        let certain = noted || (!inside_microsoft && (alone || !may_be_inside(hop)));
        return Some((at, certain));
    }
    None
}

/// Exchange Online hands messages on between addresses that no customer can have. Mail between
/// two of its customers never leaves them, so the note about the client is needed as well.
fn is_inside_microsoft(hop: &Hop) -> bool {
    const SECOND: [u16; 6] = [0x1086, 0x1096, 0x10a6, 0x10b6, 0x10c6, 0x10d6];
    let own = matches!(hop.address, Some(IpAddr::V6(address))
        if address.segments()[0] == 0x2603 && SECOND.contains(&address.segments()[1]));
    own && hop
        .by
        .as_deref()
        .is_some_and(|by| same_receiver(by, "outlook.com"))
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

/// Whether the client has a name like that of the receiver. It can be another server of the
/// receiver, or a stranger at the same provider.
fn may_be_inside(hop: &Hop) -> bool {
    let Some(by) = &hop.by else {
        return false;
    };
    [&hop.host, &hop.helo]
        .into_iter()
        .flatten()
        .any(|name| same_receiver(name, by))
}

/// The address in the topmost note about SPF, which is above the step from outside or directly
/// below it. A note further down is not looked at when the first one names no address.
fn noted(message: &Message, end: usize) -> Option<IpAddr> {
    message
        .fields
        .iter()
        .enumerate()
        .take_while(|(index, field)| *index <= end || is_trace(field))
        .find(|(_, field)| field.is("Received-SPF") || field.is("Authentication-Results"))
        .and_then(|(_, field)| claims::address(&field.text()))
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
