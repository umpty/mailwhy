<img src=".github/logo.svg" width="72" height="72" alt="">

# mailwhy

Reads one received message and shows why it was not trusted, with the DNS record that fixes it.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- mailwhy
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name mailwhy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/mailwhy` and `brew upgrade`.

## Usage

Save the message from the program that received it, with "save as", "download original" or "show original", and give it the file:

```sh
mailwhy message.eml
```

```
From      shop.example
Client    192.0.2.10 (mail.shop.example), according to mx.receiver.example, 2025-12-01 10:00 UTC
SPF       permerror shop.example: there are 2 SPF records, and only one is allowed
DKIM      none      the message has no signature
DMARC     fail      shop.example asks for p=reject

Cause     SPF of shop.example fails: there are 2 SPF records, and only one is allowed.
Fix       Only if 192.0.2.10 is a server of yours or of a provider you use.
          If it is not, this message is forged and has to fail.
          The TXT record at shop.example becomes:

          v=spf1 mx ip4:192.0.2.10 ~all

          It comes in place of:
            v=spf1 mx -all
            v=spf1 ip4:192.0.2.10 ~all
          It leaves out: -all
Checked   With this record in DNS this message passes DMARC.
```

A record is only shown after it was tried: mailwhy checks the whole message once more with the record in place. It never shows one that does not make the message pass, that DNS does not accept at that name, or that lets everybody send. When no record helps, it says what else has to happen.

Every message can be forged. Advice that would make a message pass begins with what has to be true first. Read that line before you publish anything.

More examples:

```sh
mailwhy - < message.eml
mailwhy --json message.eml
mailwhy --domain example.com
mailwhy --server 1.1.1.1 message.eml
mailwhy --save-dns names.dns message.eml
mailwhy --dns names.dns message.eml
```

`--save-dns` keeps the DNS answers next to the message, and `--dns` uses them later without a network. Such a file can be written by hand too, to try a record before it is published:

```
example.com TXT v=spf1 ip4:192.0.2.10 -all
_dmarc.example.com TXT !nodata
* !nxdomain
```

The last line says that nothing else exists. Without it a question that the file does not answer is unknown. `!timeout` and `!servfail` are the other answers without a value.

### What it finds

- SPF: a server that is not allowed, two records, mistakes in a record, an `include` that is gone, more than 10 lookups and what each term costs.
- DKIM: a key that is missing, at the wrong name, damaged, cut off, withdrawn or of another server. It tells a wrong key from a changed message, and says when the signature is right again without the lines or the subject tag of a mailing list.
- DMARC by RFC 9989: whether what was proven belongs to the domain in From. It says so when receivers that still follow RFC 7489 come to another result.
- ARC: the servers that passed the message on, and what the first of them found.
- Whether the server has a host name that leads back to its address.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The domain in From is proven, or the records of `--domain` have no mistake |
| 1 | It is not proven, or a record has a mistake or lets everybody send |
| 2 | Wrong usage |
| 3 | The check could not be finished: a name server did not answer, or it is not certain which server handed the message over |

`mailwhy --help` describes every option, [docs/json.md](docs/json.md) the JSON. `mailwhy --completions <shell>` prints a completion script and `mailwhy --man` the manual page.

### What to know

- Only questions to name servers leave the machine. They hold the domains of the message and the address of the server that handed it over, and never a mail address, a subject or a text. An SPF record can ask for the part of the sender before the `@`. That is left unanswered unless you give `--reveal-sender`.
- A question also shows the owner of a domain that somebody looks at the message, as with every program that checks DKIM. `--dns` asks nothing.
- DNS is asked now, not when the message arrived. After a week the output says so.
- Anybody can write `Received` lines, and those of a stranger stand right below the ones of your receiver. mailwhy goes down from the top and stops at the first line that can be the step from outside. It goes past a line only when the line below is the one that it names as its server, or when the line is a step inside one server (LMTP, POP3, IMAP, a fetching program). A line that says that the message began on that machine, such as `from userid 33` or `invoked by uid`, ends the search: the client is unknown. When it is not certain that this line names the client, the client is unknown, the exit code is 3, and you give it with `--client`. That happens with a receiver behind Docker, a load balancer or a filter of its own, where the top line has a private address, and with a server at the same provider as the receiver.
- To choose the address for `--client`, look for the line that your own receiver wrote when the message came in from outside. The output names the addresses that it can be, and a stranger can have written each of them. When the top line shows no public address, the right one may not be in the message at all, and stands in the log of the mail server.
- With a filter of the receiver in between, the client is that filter. The output then says so as a third possibility.
- A record for SPF that lets everybody send is found by asking it for addresses that nobody uses, also through macros and `include`. It is then the first thing said, and nothing is proposed that keeps it open. A record that goes in front of a refusal of your own says so.
- A DMARC record that is proposed asks for `p=none`, and the output names what it leaves out of the old one. Put the old policy back when the reports show that your own mail passes.
- Passing these checks does not mean the inbox. Content and reputation count too, and one message does not show them.
- DKIM2 is not checked. The output says so when a message has it.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
