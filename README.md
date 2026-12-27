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
Fix       The TXT record at shop.example becomes:

          v=spf1 mx ip4:192.0.2.10 ~all

          It comes in place of:
            v=spf1 mx -all
            v=spf1 ip4:192.0.2.10 ~all
Checked   With this record in DNS this message passes DMARC.
```

The record is only shown after it was tried: mailwhy checks the whole message once more with the record in place, and says nothing when it does not pass. When no record is proven to help, it says what else has to happen.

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
| 1 | It is not proven, or a record has a mistake |
| 2 | Wrong usage |
| 3 | The check could not be finished: a name server did not answer, or the message does not show who sent it |

`mailwhy --help` describes every option, [docs/json.md](docs/json.md) the JSON. `mailwhy --completions <shell>` prints a completion script and `mailwhy --man` the manual page.

### What to know

- Only questions to name servers leave the machine. They hold the domains of the message, never an address, a subject or a text. An SPF record can ask for the part of the sender before the `@`. That is left unanswered unless you give `--reveal-sender`.
- A question also shows the owner of a domain that somebody looks at the message, as with every program that checks DKIM. `--dns` asks nothing.
- DNS is asked now, not when the message arrived. After a week the output says so.
- It believes only the fields that the receiver wrote itself, which are the ones on top, and names that server. When they do not show which server handed the message over, give it with `--client`.
- A forged message fails for good reasons. A record that lets another server send is shown with the condition that the server is yours.
- Passing these checks does not mean the inbox. Content and reputation count too, and one message does not show them.
- DKIM2 is not checked. The output says so when a message has it.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
