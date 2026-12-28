use std::fmt::Write;

use super::Report;
use super::words::{
    arc_problem, author, cause, missing_text, note_text, premise, problem_text, reason_text,
    without_record,
};
use crate::advice::{Condition, Fix};
use crate::arc;
use crate::dkim;
use crate::dmarc::{self, Proven};
use crate::dns::recorded;
use crate::judge::Verdict;
use crate::spf;

const LABEL_WIDTH: usize = 10;
const LONGEST_VALUE: usize = 1000;
const LONGEST_STRING: usize = 255;
const ADVISED_SIZE: usize = 450;

/// Lines with a label in front. Everything that is shown passes here, and nothing in it can move
/// the cursor, end the line or hide itself.
#[derive(Default)]
pub struct Lines(String);

impl Lines {
    pub fn add(&mut self, label: &str, value: &str) {
        _ = writeln!(self.0, "{label:LABEL_WIDTH$}{}", shorten(&clean(value)));
    }

    /// The label stands before the first of the lines only.
    pub fn list(&mut self, label: &str, values: impl IntoIterator<Item = String>) {
        for (index, value) in values.into_iter().enumerate() {
            self.add(if index == 0 { label } else { "" }, &value);
        }
    }

    /// A value to copy, which is never cut off.
    pub fn whole(&mut self, value: &str) {
        _ = writeln!(self.0, "{:LABEL_WIDTH$}{}", "", clean(value));
    }

    pub fn space(&mut self) {
        self.0.push('\n');
    }

    pub fn into_text(self) -> String {
        self.0
    }
}

pub fn clean(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            ' '..='~' => plain.push(character),
            _ => plain.extend(character.escape_unicode()),
        }
    }
    plain
}

fn shorten(text: &str) -> String {
    if text.len() <= LONGEST_VALUE {
        return text.to_owned();
    }
    format!(
        "{} ... ({} more characters)",
        &text[..LONGEST_VALUE],
        text.len() - LONGEST_VALUE
    )
}

/// The report for a person.
pub fn render(report: &Report) -> String {
    let judged = &report.judged;
    let mut lines = Lines::default();
    lines.add("From", &author(&report.author));
    lines.add("Client", &client(report));
    lines.add("SPF", &spf_line(report));
    if judged.dkim.is_empty() {
        lines.add("DKIM", &result("none", "the message has no signature"));
    }
    lines.list(
        "DKIM",
        judged.dkim.iter().map(|checked| dkim_line(report, checked)),
    );
    if judged.arc.outcome != arc::Outcome::None {
        lines.add("ARC", &arc_line(&judged.arc));
    }
    if let Some(dmarc) = &judged.dmarc {
        lines.add("DMARC", &dmarc_line(dmarc));
    }
    if let Some(claims) = &report.claims {
        let results: Vec<String> = claims
            .results
            .iter()
            .map(|(method, result)| format!("{method}={result}"))
            .collect();
        let server = claims.server.as_deref().or(report.border.by.as_deref());
        lines.add(
            "Receiver",
            &format!(
                "{}, by {}",
                results.join(" "),
                server.unwrap_or("a server without a name")
            ),
        );
    }
    lines.space();
    lines.list(
        if report.verdict == Verdict::Pass {
            "Result"
        } else {
            "Cause"
        },
        cause(report),
    );
    match &report.advice.fix {
        Some(fix) => add_fix(&mut lines, report, fix),
        None => lines.list(label(report), without_record(report)),
    }
    lines.list("Note", report.notes.iter().map(note_text));
    lines.into_text()
}

fn client(report: &Report) -> String {
    let border = &report.border;
    let Some(client) = border.client else {
        return "unknown".into();
    };
    let mut line = client.to_string();
    match (&border.host, &border.helo) {
        (Some(host), _) => _ = write!(line, " ({host})"),
        (None, Some(helo)) if !helo.is_empty() => _ = write!(line, " (calls itself {helo})"),
        _ => {}
    }
    if border.given {
        line.push_str(", as given");
    } else if let Some(by) = &border.by {
        _ = write!(line, ", according to {by}");
    }
    if let Some(arrived) = border.arrived {
        _ = write!(line, ", {}", arrived.strftime("%Y-%m-%d %H:%M UTC"));
    }
    line
}

pub fn result(word: &str, rest: &str) -> String {
    format!("{word:10}{rest}")
}

fn counts(dmarc: Option<&dmarc::Checked>, domain: &str) -> &'static str {
    let aligned = dmarc.is_some_and(|dmarc| {
        dmarc
            .aligned
            .iter()
            .any(|proven| proven.domain.eq_ignore_ascii_case(domain))
    });
    if aligned {
        ""
    } else {
        ", which does not count for this From"
    }
}

fn spf_line(report: &Report) -> String {
    let checked = match &report.judged.spf {
        Ok(checked) => checked,
        Err(missing) => return result("unknown", missing_text(*missing)),
    };
    let mut rest = checked.domain.clone();
    if report.envelope.as_deref() == Some("") {
        rest.push_str(" (HELO, as the envelope sender is empty)");
    }
    if checked.outcome == spf::Outcome::Pass {
        rest.push_str(counts(report.judged.dmarc.as_ref(), &checked.domain));
    }
    match (&checked.problem, &checked.term) {
        (Some(problem), _) => {
            _ = write!(rest, ": {}", problem_text(problem, &checked.domain));
        }
        (None, Some(term)) => _ = write!(rest, ": by {term}"),
        (None, None) if checked.outcome == spf::Outcome::None => {
            rest.push_str(" has no SPF record");
        }
        (None, None) => rest.push_str(": no term of its record matches"),
    }
    result(checked.outcome.word(), &rest)
}

fn dkim_line(report: &Report, checked: &dkim::Checked) -> String {
    let mut rest = if checked.domain.is_empty() {
        "a signature".to_owned()
    } else {
        format!("{}, selector {}", checked.domain, checked.selector)
    };
    match &checked.reason {
        None => rest.push_str(counts(report.judged.dmarc.as_ref(), &checked.domain)),
        Some(reason) => _ = write!(rest, ": {}", reason_text(reason)),
    }
    result(checked.outcome.word(), &rest)
}

fn arc_line(checked: &arc::Checked) -> String {
    let mut rest = checked.sealers.join(", ");
    match &checked.problem {
        None if checked.first.is_empty() => {}
        None => {
            let first: Vec<String> = checked
                .first
                .iter()
                .map(|(method, result)| format!("{method}={result}"))
                .collect();
            _ = write!(rest, ", of which the first found {}", first.join(" "));
        }
        Some(problem) if rest.is_empty() => rest = arc_problem(problem),
        Some(problem) => _ = write!(rest, ": {}", arc_problem(problem)),
    }
    result(checked.outcome.word(), &rest)
}

pub fn policy_text(found: &dmarc::Found) -> String {
    match found.policy {
        None => format!("{} has a record that cannot be used", found.domain),
        Some(policy) => {
            let test = if found.record.testing() {
                ", in test mode"
            } else {
                ""
            };
            format!("{} asks for p={}{test}", found.domain, policy.word())
        }
    }
}

fn dmarc_line(checked: &dmarc::Checked) -> String {
    let mut parts = Vec::new();
    match (&checked.found, checked.several.first()) {
        (Some(found), _) => parts.push(policy_text(found)),
        (None, Some(domain)) => parts.push(format!("{domain} has several records")),
        (None, None) if checked.failure.is_none() => {
            parts.push(format!("{} has no record", checked.organization));
        }
        (None, None) => {}
    }
    if let Some((name, failure)) = &checked.failure {
        parts.push(format!("{name}: {failure}"));
    }
    if checked.outcome == dmarc::Outcome::Pass {
        parts.push(format!("proven by {}", proofs(checked)));
    }
    result(checked.outcome.word(), &parts.join(", "))
}

/// The proven domains, each with the checks that proved it.
pub fn proofs(checked: &dmarc::Checked) -> String {
    let methods = |domain: &str| {
        let by = |by, name: &'static str| {
            let proves = |proven: &&Proven| proven.by == by && proven.domain == domain;
            checked.aligned.iter().find(proves).map(|_| name)
        };
        let found = [by(dmarc::By::Spf, "SPF"), by(dmarc::By::Dkim, "DKIM")];
        found
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let mut domains: Vec<&str> = checked
        .aligned
        .iter()
        .map(|proven| proven.domain.as_str())
        .collect();
    domains.sort_unstable();
    domains.dedup();
    let proofs: Vec<String> = domains
        .into_iter()
        .map(|domain| format!("{} of {domain}", methods(domain)))
        .collect();
    proofs.join(" and ")
}

fn label(report: &Report) -> &'static str {
    if report.verdict == Verdict::Pass {
        "Advice"
    } else {
        "Fix"
    }
}

fn add_fix(lines: &mut Lines, report: &Report, fix: &Fix) {
    let mut before = fix
        .condition()
        .map_or_else(Vec::new, |condition| premise(report, condition));
    before.push(format!("The TXT record at {} becomes:", fix.name()));
    lines.list(label(report), before);
    lines.space();
    lines.whole(fix.text());
    lines.space();
    if fix.text().len() > LONGEST_STRING {
        lines.add(
            "",
            "In a zone file it is written in pieces of at most 255 characters:",
        );
        lines.space();
        lines.whole(&recorded::quote(fix.text().as_bytes()));
        lines.space();
    }
    if let Some(elsewhere) = fix.elsewhere() {
        lines.add(
            "",
            &format!("It is at {elsewhere} now, the wrong name. Move it only if you put it there."),
        );
    }
    if matches!(fix.condition(), Some(Condition::FirstRecord(_))) {
        lines.add(
            "",
            "This domain had no SPF record. Add every other server that sends for it too.",
        );
    }
    if !fix.replaces().is_empty() {
        lines.add("", "It comes in place of:");
        lines.list("", fix.replaces().iter().map(|text| format!("  {text}")));
    }
    if let Some(term) = fix.overrules() {
        lines.add(
            "",
            &format!("It overrules {term}, which refuses this server now. Keep that term and the server stays refused."),
        );
    }
    if !fix.leaves_out().is_empty() {
        lines.add(
            "",
            &format!("It leaves out: {}", fix.leaves_out().join("; ")),
        );
        if fix
            .leaves_out()
            .iter()
            .any(|part| ["p=quarantine", "p=reject"].contains(&part.to_ascii_lowercase().as_str()))
        {
            lines.add(
                "",
                "Put that policy back when the reports show that your own mail passes.",
            );
        }
    }
    if fix.text().starts_with("v=spf1") && fix.size() > ADVISED_SIZE {
        lines.add(
            "",
            &format!(
                "The TXT records at that name take {} bytes together. Above {ADVISED_SIZE} some receivers fail to get them (RFC 7208, 3.4).",
                fix.size()
            ),
        );
    }
    let passes = if report.has_policy() || fix.name().starts_with("_dmarc.") {
        "passes DMARC"
    } else {
        "is proven"
    };
    lines.add(
        "Checked",
        &format!("With this record in DNS this message {passes}."),
    );
}
