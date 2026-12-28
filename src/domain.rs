use serde_json::json;

use crate::dmarc::{self, Rules};
use crate::dns::{Dns, Failure};
use crate::judge::Verdict;
use crate::report::json::ascii;
use crate::report::text::{Lines, policy_text, result};
use crate::report::words::{cost_lines, gone_line, problem_text};
use crate::spf::{self, Cost, Problem};

const NO_SELECTOR: &str = "the key is at a selector, which only a message shows";

/// The SPF and DMARC records of a domain, without a message.
pub struct Records {
    domain: String,
    spf: Result<Option<(String, Cost)>, Problem>,
    dmarc: dmarc::Checked,
    /// The SPF record lets everybody send.
    everybody: bool,
}

impl Records {
    pub fn look_up(domain: &str, dns: &dyn Dns) -> Self {
        let spf = spf::published(domain, dns).map(|record| {
            record.map(|text| {
                let cost = spf::cost(domain, &text, dns);
                (text, cost)
            })
        });
        let dmarc = dmarc::check(domain, &[], Rules::Walk, dns);
        let everybody =
            matches!(&spf, Ok(Some((text, _))) if spf::allows_everybody(domain, text, dns));
        Self {
            domain: domain.to_owned(),
            spf,
            dmarc,
            everybody,
        }
    }

    fn problem(&self) -> Option<&Problem> {
        match &self.spf {
            Ok(Some((_, cost))) => cost.problem.as_ref(),
            Ok(None) => None,
            Err(problem) => Some(problem),
        }
    }

    fn failure(&self) -> Option<&Failure> {
        match self.problem() {
            Some(Problem::Dns { failure, .. }) => Some(failure),
            _ => self.dmarc.failure.as_ref().map(|(_, failure)| failure),
        }
    }

    /// Whether the records can work. A record that is missing is no mistake.
    pub fn verdict(&self) -> Verdict {
        let wrong_policy = !self.dmarc.several.is_empty()
            || self
                .dmarc
                .found
                .as_ref()
                .is_some_and(|found| found.policy.is_none());
        match self.problem() {
            Some(problem) if !matches!(problem, Problem::Dns { .. }) => Verdict::Fail,
            _ if wrong_policy || self.everybody => Verdict::Fail,
            _ if self.failure().is_some() => Verdict::Unknown,
            _ => Verdict::Pass,
        }
    }

    fn spf_word(&self) -> &'static str {
        match (self.problem(), &self.spf) {
            (Some(Problem::Dns { .. }), _) => "unknown",
            (Some(_), _) => "wrong",
            _ if self.everybody => "wrong",
            (None, Ok(None)) => "none",
            (None, _) => "found",
        }
    }

    fn dmarc_word(&self) -> &'static str {
        let several = !self.dmarc.several.is_empty();
        match &self.dmarc.found {
            _ if self.dmarc.failure.is_some() => "unknown",
            _ if several => "wrong",
            Some(found) if found.policy.is_none() => "wrong",
            Some(_) => "found",
            None => "none",
        }
    }

    pub fn text(&self) -> String {
        let mut lines = Lines::default();
        lines.add("Domain", &self.domain);
        let mut about = Vec::new();
        about.extend(
            self.problem()
                .map(|problem| problem_text(problem, &self.domain)),
        );
        if self.everybody {
            about.push("it lets everybody send".to_owned());
        }
        if let Ok(Some((text, cost))) = &self.spf {
            about.push(text.clone());
            about.extend(gone_line(cost));
            if cost.lookups > 0 {
                about.extend(cost_lines(cost));
            }
        }
        if about.is_empty() {
            about.push("there is no record".to_owned());
        }
        lines.add(
            "SPF",
            &result(self.spf_word(), about.first().map_or("", String::as_str)),
        );
        lines.list("", about.into_iter().skip(1).map(|line| result("", &line)));
        let mut about = Vec::new();
        if let Some((name, failure)) = &self.dmarc.failure {
            about.push(format!("{name}: {failure}"));
        }
        about.extend(
            self.dmarc.several.iter().map(|domain| {
                format!("{domain} has several records, which count as none. Keep one")
            }),
        );
        if let Some(found) = &self.dmarc.found {
            about.push(policy_text(found));
            about.push(found.record.text.clone());
        }
        if about.is_empty() {
            about.push("no record applies".to_owned());
        }
        lines.add(
            "DMARC",
            &result(self.dmarc_word(), about.first().map_or("", String::as_str)),
        );
        lines.list("", about.into_iter().skip(1).map(|line| result("", &line)));
        lines.add("DKIM", &result("unknown", NO_SELECTOR));
        lines.into_text()
    }

    pub fn json(&self) -> String {
        let (record, cost) = match &self.spf {
            Ok(Some((text, cost))) => (Some(text), Some(cost)),
            _ => (None, None),
        };
        ascii(&json!({
            "result": self.verdict().word(),
            "domain": self.domain,
            "spf": {
                "result": self.spf_word(),
                "record": record,
                "everybody": self.everybody,
                "lookups": cost.map(|cost| cost.lookups),
                "reason": self.problem().map(|problem| problem_text(problem, &self.domain)),
            },
            "dmarc": {
                "result": self.dmarc_word(),
                "domain": self.dmarc.found.as_ref().map(|found| &found.domain),
                "record": self.dmarc.found.as_ref().map(|found| &found.record.text),
                "policy": self.dmarc.found.as_ref().and_then(|found| found.policy).map(dmarc::Policy::word),
                "several": self.dmarc.several,
                "reason": self.dmarc.failure.as_ref().map(|(name, failure)| format!("{name}: {failure}")),
            },
            "dkim": { "result": "unknown", "reason": NO_SELECTOR },
        }))
    }
}
