use std::fmt::Write;

use serde_json::{Value, json};

use super::Report;
use super::text::policy_text;
use super::words::{
    arc_problem, cause, missing_text, note_text, problem_text, reason_text, without_record,
};
use crate::advice::{Cause, Condition, Fix};
use crate::dmarc::By;
use crate::judge::{Author, Judged, Reverse, Verdict};

/// The report for a program, as one line. It never holds a part of an address before the `@`, a
/// subject or a body.
pub fn render(report: &Report) -> String {
    ascii(&value(report))
}

/// Every character outside of ASCII is escaped, so that none of them can deceive in a terminal.
pub fn ascii(value: &Value) -> String {
    let mut plain = String::new();
    for character in value.to_string().chars() {
        if (' '..='~').contains(&character) {
            plain.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                _ = write!(plain, "\\u{unit:04x}");
            }
        }
    }
    plain.push('\n');
    plain
}

fn value(report: &Report) -> Value {
    let border = &report.border;
    json!({
        "result": report.verdict.word(),
        "from": match &report.author {
            Author::One(domain) => Some(domain),
            _ => None,
        },
        "envelope": report.envelope,
        "client": {
            "address": border.client,
            "host": border.host,
            "helo": border.helo,
            "according_to": if border.given { None } else { border.by.as_ref() },
            "given": border.given,
            "candidates": border.candidates,
            "arrived": border.arrived.map(|at| at.to_string()),
            "reverse": report.reverse.as_ref().map(|reverse| match reverse {
                Reverse::Name(_) => "pass",
                Reverse::OneWay(_) => "fail",
                Reverse::None => "none",
                Reverse::Unknown(_) => "unknown",
            }),
        },
        "spf": spf(&report.judged),
        "dkim": dkim(&report.judged),
        "arc": {
            "result": report.judged.arc.outcome.word(),
            "sealers": report.judged.arc.sealers,
            "reason": report.judged.arc.problem.as_ref().map(arc_problem),
        },
        "dmarc": dmarc(&report.judged),
        "receiver": report.claims.as_ref().map(|claims| json!({
            "server": claims.server,
            "results": claims.results.iter().map(|(method, result)| ((*method).to_owned(), json!(result)))
                .collect::<serde_json::Map<_, _>>(),
        })),
        "cause": cause_name(&report.advice.cause),
        "explanation": cause(report),
        "fix": report.advice.fix.as_ref().map(fix),
        "alias": report.advice.alias.as_ref().map(|(name, target)| json!({
            "name": name,
            "target": target,
        })),
        "steps": if report.advice.fix.is_some() { Vec::new() } else { without_record(report) },
        "notes": report.notes.iter().map(note_text).collect::<Vec<_>>(),
        "unknown": report.verdict == Verdict::Unknown || has_unknown(&report.judged),
    })
}

fn has_unknown(judged: &Judged) -> bool {
    judged
        .spf
        .as_ref()
        .map_or(true, |spf| spf.outcome == crate::spf::Outcome::Unknown)
        || judged
            .dkim
            .iter()
            .any(|one| one.outcome == crate::dkim::Outcome::Unknown)
        || judged.arc.outcome == crate::arc::Outcome::Unknown
        || judged
            .dmarc
            .as_ref()
            .is_some_and(|one| one.outcome == crate::dmarc::Outcome::Unknown)
}

fn counts(judged: &Judged, by: By, domain: &str) -> bool {
    judged.dmarc.as_ref().is_some_and(|dmarc| {
        dmarc
            .aligned
            .iter()
            .any(|proven| proven.by == by && proven.domain.eq_ignore_ascii_case(domain))
    })
}

fn spf(judged: &Judged) -> Value {
    match &judged.spf {
        Ok(checked) => json!({
            "result": checked.outcome.word(),
            "domain": checked.domain,
            "counts": counts(judged, By::Spf, &checked.domain),
            "record": checked.record,
            "term": checked.term,
            "everybody": judged.everybody,
            "lookups": checked.lookups,
            "reason": checked.problem.as_ref().map(|problem| problem_text(problem, &checked.domain)),
        }),
        Err(missing) => json!({
            "result": "unknown",
            "domain": null,
            "counts": false,
            "record": null,
            "term": null,
            "everybody": false,
            "lookups": 0,
            "reason": missing_text(*missing),
        }),
    }
}

fn dkim(judged: &Judged) -> Vec<Value> {
    judged
        .dkim
        .iter()
        .map(|checked| {
            json!({
                "result": checked.outcome.word(),
                "domain": checked.domain,
                "selector": checked.selector,
                "counts": checked.outcome == crate::dkim::Outcome::Pass
                    && counts(judged, By::Dkim, &checked.domain),
                "bits": checked.bits,
                "record": checked.record,
                "reason": checked.reason.as_ref().map(reason_text),
            })
        })
        .collect()
}

fn dmarc(judged: &Judged) -> Value {
    judged.dmarc.as_ref().map_or(Value::Null, |checked| {
        json!({
            "result": checked.outcome.word(),
            "domain": checked.found.as_ref().map(|found| &found.domain),
            "record": checked.found.as_ref().map(|found| &found.record.text),
            "policy": checked.found.as_ref().and_then(|found| found.policy).map(crate::dmarc::Policy::word),
            "testing": checked.found.as_ref().is_some_and(|found| found.record.testing()),
            "organization": checked.organization,
            "reason": match (&checked.failure, &checked.found) {
                (Some((name, failure)), _) => Some(format!("{name}: {failure}")),
                (None, Some(found)) => Some(policy_text(found)),
                (None, None) => None,
            },
        })
    })
}

fn fix(fix: &Fix) -> Value {
    json!({
        "name": fix.name(),
        "type": "TXT",
        "value": fix.text(),
        "strings": fix.pieces(),
        "leaves_out": fix.leaves_out(),
        "overrules": fix.overrules(),
        "replaces": fix.replaces(),
        "found_at": fix.elsewhere(),
        "only_if_known": match fix.condition() {
            Some(Condition::KnownClient(client) | Condition::FirstRecord(client)) => Some(client),
            Some(Condition::OwnMessage) | None => None,
        },
        "only_if_sent": fix.condition() == Some(&Condition::OwnMessage),
        "first_record": matches!(fix.condition(), Some(Condition::FirstRecord(_))),
    })
}

fn cause_name(cause: &Cause) -> Option<&'static str> {
    Some(match cause {
        Cause::NotHere => return None,
        Cause::NoAuthor => "no-author",
        Cause::SeveralAuthors => "several-authors",
        Cause::Signature { .. } => "signature",
        Cause::Sender => "sender",
        Cause::Forwarded(_) => "forwarded",
        Cause::Exact(_) => "exact-domain",
        Cause::Untied(_) => "no-shared-record",
        Cause::OnlyOthers(_) => "other-domain",
        Cause::NoProof => "no-proof",
        Cause::OpenRecord => "open-record",
        Cause::Unknown => "unknown",
    })
}
