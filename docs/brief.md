# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

A message lands in spam or is refused, and nobody says why. The answer is in the message and in DNS, spread over SPF, DKIM, DMARC and ARC. Tools for one domain check records without knowing the message, so they cannot see that the provider signs with another domain, that a list added two lines, or that the key is one label too deep. Web services can, but the message goes to a stranger. And advice found on the web breaks things: a second SPF record next to the first makes every check of the domain fail.

## Users

People who send mail for a domain of their own or of a customer, through a provider or a server: administrators, developers, small companies with one technical person. They can save a message to a file and change a DNS record. They do not know what alignment is.

## Prior art

The first two were run in a container without a network on 2026-12-28, against a name server of our own, with five faults: a server that is not allowed, two SPF records, a key published at `s1._domainkey.example.com.example.com`, two lines added by a list, and a provider that signs with its own domain.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| mailauth 8.2.3, Node | Used | Every verdict was right. Follows RFC 9989. The most careful one of all | Gives results for programs: `no key`, `body hash did not verify`, `multiple SPF records found`. No cause, no record, in none of the five. Asks for Node | Its results, as the reference for ours |
| checkdmarc 6.0.4, Python | Used | Reads the records of a domain with lookups and warnings. Found the two SPF records | Reads no message. In the other four cases it said nothing about the fault, because the records are valid on their own or are at a selector | Counting lookups for each term |
| mail-auth 0.17.3, Rust library | Used, in the comparison | Complete, used by a mail server | Accepts the first of two SPF records, and stops reading a record at the term that matches, so it passes what others refuse. A result without the reason | Nothing. It is the second reference |
| pyspf 2.0.14, dkimpy 1.1.8 | Used, in the comparison | The reference for SPF, with its test suite. Signs with ARC | One check each | The test suite of RFC 7208 |
| happyDeliver, Go | Read | A full report with grades, block lists and spam filters | Needs a mail server of its own that receives a test message | Nothing |
| Phishing analyzers, about ten on GitHub | Read | Take an `.eml` file | Most believe the `Authentication-Results` in the file, which anybody can write. They ask whether a message is evil, not what its sender has to repair | Nothing |

## What makes this one worth using

1. **A record that is proven.** The record on the screen was tried: the whole message is checked again with it in place. It is shown only when the message passes, when DNS accepts it at that name, when it does not let everybody send, and with what has to be true about the message first. A worker makes 5,000 messages every week and puts the 1,700 records or so that come out of them in place. It fails when NSD, a real name server, does not take one of them, or when mailauth refuses the message.
2. **The cause, not the result.** An RSA signature gives back the hash that was signed. So it tells a wrong key from a changed message, and finds the lines, the subject tag or the field that were added by taking them away again.
3. **Nothing leaves the machine** but questions to name servers, and those hold the domains of the message and the address of the server that handed it over, never a mail address, a subject or a text.

## Stack

Rust: one binary for people without a toolchain, and it parses untrusted input. The library `mail-auth` was the reason to look at Rust and is not used in the program: it returns a result, and every cause here needs what happened inside, such as the term that decided, the count of lookups and the hash that was signed. The four checks are written here and compared with it. Cryptography comes from `ring`, DNS from `hickory-resolver`.

## Scope

- One message in a file or on standard input: plain, out of a mailbox with one message, or of Apple Mail.
- SPF (RFC 7208), DKIM (RFC 6376, 8301, 8463), DMARC (RFC 9989, and RFC 7489 next to it), ARC (RFC 8617), and the host name of the client.
- One cause, and one record or the steps that take it away.
- `--domain` for the records alone, `--json`, and DNS answers from a file.

## Non goals

- Spam scores, block lists, content.
- Sending mail, reading a mailbox, changing DNS.
- DKIM2, BIMI, MTA-STS. A message with DKIM2 is named as such.
- Reading an Outlook `.msg` file, which does not hold the message as it was received. The program says so.

## Updates

One command installs and updates it, with the umpty installer or Homebrew. Nothing is stored between runs.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| Start, 99th percentile of 200 runs of `--version` | under 50 ms, 1.3 ms measured | `cargo bench` |
| A message of 25 MB with `--dns`, median of 11 | under 0.5 s, 79 ms measured | `cargo bench` |
| Memory for that message | under 150 MiB, 76 MiB measured | `cargo bench` |

Measured on a Linux worker of GitHub on 2026-12-28. A worker does it every week.

## Entry points

| Input | Defended against |
|---|---|
| The message | At most 64 MiB, a head of 1 MiB and 2,000 fields. MIME parts are never opened, links and images never loaded, nothing in it is run. 20 signatures and 50 seals are checked, more are named. The search for a change stops after 500 guesses or 64 MiB. Comments in addresses may be nested 20 deep |
| Fields that claim something | Only those that the receiver certainly wrote are believed, see Choices |
| DNS answers | Read as bytes. At most 400 questions, one minute, 10 SPF lookups and 2 empty ones. A name server that is silent twice in a row is not asked again |
| The file of `--dns` | At most 16 MiB, the line that is wrong is named |
| Output | Everything that is not printable ASCII is escaped, in text and in JSON |
| Domains in a message | Looked up as they are. The owner can see that, which the README says |

Out of scope: a receiver that does not remove `Authentication-Results` with its own name from incoming mail, as RFC 8601 asks. The claim is then shown as that of the receiver. It never changes a result.

## Choices

- **Every message can be forged until it is proven.** A line that the client can have written is never a reason to believe a line below it.
- **Which `Received` counts.** From the top down, the first step that can be the one from outside. Only what a client cannot choose passes a step over: a line without `from`, which no server writes for a message from outside (RFC 5321, 4.4), LMTP, which is not spoken between strangers (RFC 2033), and the inner addresses of Exchange Online together with its note about the client. A private address, a line without an address and a name like that of the receiver are no proof. The client is then unknown and the exit code 3, unless the receiver wrote a note that names the client of that same line. A receiver with a filter on `localhost` is asked for `--client` each time. That is the price.
- **A condition before every advice** that would make a message pass, because a stranger can send any message he likes. A record that adds a server is not shown at all when the domain has a signature in the message, or when an earlier step shows that it was forwarded.
- **No record that lets everybody send**: a passing `all`, networks that together are more than a half of a /4, or a condition that always holds, also behind an `include`. When the domain has one already, a pass proves nothing and the result is not `pass`.
- **A name with an alias gets no record.** What is found there belongs to another owner, and DNS allows nothing next to a CNAME.
- **Never a stricter policy.** A DMARC record that is proposed asks for `p=none`, also when the broken one asked for more. With a policy that starts to work, mail that nobody looked at would be refused. Everything that a repair leaves out is named.
- **Two SPF records are put together** only when neither refuses an address by name, and the milder of the two endings is kept.
- **A length in a signature** (`l=`) is accepted, as the standard says, and named, because some receivers refuse it.
- **Names of tags in a DMARC record are case sensitive**, because RFC 9989 takes them from DKIM. Some receivers read `P=` as `p=`.
- **The exit code** is 1 only when the message is certainly not proven. A missing DMARC record is advice.

## Deviations

- Arguments that are no command: `--man` and `--completions` are options, because a file can be called `man`.
- No `--quiet` and no `--color`: the exit code is the short answer, and there is no color.

## Done

- The test suite of RFC 7208 passes, and the example of RFC 8463.
- On generated messages with every kind of fault there is none where this program stands alone against the other implementations, and each difference with one of them has a known reason.
- In the comparison the client is never another one than the real one, with lines of a stranger below those of ten forms of receivers.
- mailauth accepts every message with the proposed record in place.
- Marker words in the addresses, the subject and the text of a message never show up in any output.
- A name server that never answers gives `unknown` and exit code 3.
- Every option, exit code and JSON field is documented and tested.
