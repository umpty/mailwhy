use mailwhy::dmarc::By;
use mailwhy::report::{json, text};
use proptest::prelude::*;

use super::{Case, file};

#[derive(Clone, Debug)]
enum Damage {
    Byte(usize, u8),
    Cut(usize, usize),
    Repeat(usize, usize),
    Word(usize, &'static str),
}

fn damage() -> impl Strategy<Value = Damage> {
    let words = prop::sample::select(vec![
        "(",
        "\"",
        "<",
        ">",
        "[",
        "=",
        ";",
        ":",
        "%{",
        "%{\u{fc}}",
        "@",
        ",",
        "\n",
        "\r",
        "\0",
        "\u{202e}",
        "\u{1b}[2J",
        "From: x@y.example\n",
        "DKIM-Signature: ",
        "Received: from [",
        "l=99999999999999999999; ",
        "i=51; ",
        "v=spf1 ",
        "include:",
        "redirect=shop.example ",
        "p=",
        "!",
        "\\",
        "\u{fc}",
    ]);
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(at, byte)| Damage::Byte(at, byte)),
        (any::<usize>(), 1..200_usize).prop_map(|(at, length)| Damage::Cut(at, length)),
        (any::<usize>(), 1..200_usize).prop_map(|(at, length)| Damage::Repeat(at, length)),
        (any::<usize>(), words).prop_map(|(at, word)| Damage::Word(at, word)),
    ]
}

fn apply(text: &str, damages: &[Damage]) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    for damage in damages {
        let place = |at: usize, bytes: &[u8]| at % (bytes.len() + 1);
        match *damage {
            Damage::Byte(at, byte) => {
                let at = place(at, &bytes);
                if at < bytes.len() {
                    bytes[at] = byte;
                }
            }
            Damage::Cut(at, length) => {
                let at = place(at, &bytes);
                let end = (at + length).min(bytes.len());
                bytes.drain(at..end);
            }
            Damage::Repeat(at, length) => {
                let at = place(at, &bytes);
                let end = (at + length).min(bytes.len());
                let part = bytes[at..end].to_vec();
                bytes.splice(at..at, part);
            }
            Damage::Word(at, word) => {
                let at = place(at, &bytes);
                bytes.splice(at..at, word.bytes());
            }
        }
    }
    bytes
}

proptest! {
    /// Damaged messages and damaged records never stop the program or steer a terminal, and a
    /// message that is not proven is never called proven.
    #[test]
    fn survives_damage(
        message in prop::sample::select(vec!["own.eml", "simple.eml", "sealed.eml", "unsigned.eml"]),
        head in prop::collection::vec(damage(), 0..6),
        names in prop::collection::vec(damage(), 0..4),
    ) {
        let names = String::from_utf8_lossy(&apply(&file("names.dns"), &names)).into_owned();
        let changed = apply(&file(message), &head);
        let Some(report) = Case::try_report(&changed, names.as_bytes()) else {
            return Ok(());
        };
        for shown in [text::render(&report), json::render(&report)] {
            prop_assert!(shown.chars().all(|one| matches!(one, ' '..='~' | '\n')), "{shown}");
        }
        let proven = report.judged.dmarc.as_ref().is_some_and(|dmarc| {
            let counts = |by| dmarc.aligned.iter().any(|one| one.by == by);
            counts(By::Dkim) || (counts(By::Spf) && !report.judged.everybody)
        });
        prop_assert_eq!(report.verdict == mailwhy::judge::Verdict::Pass, proven);
    }
}

/// Many signatures, seals, addresses and terms at once take no more than a moment.
#[test]
fn large_input_does_not_take_long() {
    let own = file("own.eml");
    let signature = &own[own.find("DKIM-Signature").unwrap()..own.find("From: ").unwrap()];
    let many_lines = "line of text\n".repeat(1_000_000);
    let many_empty = "\n".repeat(4_000_000);
    let mailbox = format!(
        "From x Mon Dec  1 10:00:05 2025\n{own}{}",
        ">From here\n".repeat(1_000_000)
    );
    let started = std::time::Instant::now();
    for message in [
        own.replacen("From: ", &format!("{}From: ", signature.repeat(1000)), 1),
        own.replacen("From: ", &format!("{}From: ", "To: x\n".repeat(1900)), 1),
        own.replacen("From: ", &format!("From: {}", "(".repeat(500_000)), 1),
        own.replacen(
            "From: ",
            &format!("Received: from x ({}\nFrom: ", "[(".repeat(400_000)),
            1,
        ),
        own.clone() + &many_lines,
        own.clone() + &many_empty + "x\n",
        mailbox,
    ] {
        let report = Case {
            message,
            ..Case::new("own.eml")
        }
        .report();
        assert!(text::render(&report).starts_with("From"));
    }
    // Without a limit on the work these take minutes. A debug build on a busy machine is slow.
    assert!(started.elapsed().as_secs() < 100, "{:?}", started.elapsed());
}
