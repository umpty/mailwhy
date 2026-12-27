//! Reads one case per line and writes what the mail-auth library finds.

use std::io::{self, BufRead};

use base64::Engine;
// Without this one the name server library does not link.
use once_cell as _;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{ArcResult, AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator};
use mail_auth::dmarc::verify::DmarcParameters;
use serde_json::{Value, json};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let checker = MessageAuthenticator::new_system_conf().expect("name servers");
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let text = |name: &str| case[name].as_str().expect("a text").to_owned();
        let bytes = base64::engine::general_purpose::STANDARD.decode(text("message")).expect("Base64");
        let (helo, sender) = (text("helo"), text("sender"));
        let client = text("client").parse().expect("an address");
        let parameters = SpfParameters::mail_from(client, &helo, "receiver.test", &sender);
        let spf = checker.verify_spf(parameters).await;
        let Some(message) = AuthenticatedMessage::parse_with_opts(&bytes, None, false) else {
            println!("{}", json!({ "number": case["number"], "error": "parse" }));
            continue;
        };
        let dkim = checker.verify_dkim(&message).await;
        let arc = checker.verify_arc(&message).await;
        let domain = sender.rsplit('@').next().unwrap_or_default();
        let dmarc = checker
            .verify_dmarc(DmarcParameters {
                message: &message,
                dkim_output: &dkim,
                dkim2_output: None,
                mail_from_domain: domain,
                spf_output: &spf,
            })
            .await;
        println!(
            "{}",
            json!({
                "number": case["number"],
                "spf": spf.result().to_string().to_lowercase(),
                "dkim": dkim.iter().filter(|one| *one.result() == DkimResult::Pass).count(),
                "arc": match arc.result() {
                    ArcResult::Pass => "pass",
                    ArcResult::None => "none",
                    _ => "fail",
                },
                "dmarc": match dmarc.result() {
                    DmarcResult::Pass => "pass",
                    DmarcResult::None => "none",
                    _ => "fail",
                },
                "details": dkim.iter().map(|one| one.result().to_string()).collect::<Vec<_>>(),
                "policy": dmarc.policy().to_string().to_lowercase(),
            })
        );
    }
}
