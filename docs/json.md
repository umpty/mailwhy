# JSON

`--json` prints one object on one line. Fields are added in later versions, and never renamed or removed within a major version. A field without a value is `null`. The texts in `reason`, `explanation`, `steps` and `notes` are for people and can change.

## A message

| Field | Holds |
|---|---|
| `result` | `pass`: the domain in From is proven. `fail`: it is not. `unknown`: a check that decides could not be made |
| `from` | The domain in From. `null` when there is not exactly one |
| `envelope` | The domain of the envelope sender. Empty for `<>` |
| `client` | Who handed the message over: `address`, `host` (the name that the receiver found), `helo` (the name it gave itself), `according_to` (the server that is believed), `given` (by `--client`), `arrived` (RFC 3339) and `reverse` |
| `client.reverse` | `pass`: the address has a host name that leads back to it. `fail`: the name does not. `none`: it has none. `unknown` |
| `spf` | `result` (`pass`, `fail`, `softfail`, `neutral`, `none`, `permerror` or `unknown`), `domain`, `counts`, `record`, `term` (what decided), `lookups` and `reason` |
| `dkim` | One entry for each signature: `result` (`pass`, `fail` or `unknown`), `domain`, `selector`, `counts`, `bits` (of an RSA key), `record` and `reason` |
| `arc` | `result` (`none`, `pass`, `fail` or `unknown`), `sealers` (first to last) and `reason` |
| `dmarc` | `result` (`pass`, `fail`, `none` or `unknown`), `domain` (where the record is), `record`, `policy`, `testing` (`t=y`), `organization` and `reason` |
| `receiver` | What the receiver wrote down itself: `server` and `results`, by method |
| `cause` | `null` when the result is `pass`, otherwise one of the names below |
| `explanation` | The cause in sentences |
| `fix` | The record that was proven to help, or `null` |
| `steps` | What to do when there is no such record |
| `notes` | What else to know |
| `unknown` | `true` when any check could not be made, also when it does not change the result |

`counts` tells whether the domain that was proven is the one in From, or belongs to it by DMARC.

| `cause` | Meaning |
|---|---|
| `signature` | A signature of the domain does not hold |
| `sender` | The SPF record does not allow the client, or has a mistake |
| `forwarded` | Another server passed the message on |
| `exact-domain` | The DMARC record asks for exactly the same domain |
| `no-shared-record` | The proven domain belongs to the same owner, and no DMARC record ties the two |
| `other-domain` | Only another domain is proven |
| `no-proof` | Nothing is proven |
| `several-authors`, `no-author` | From does not name one domain |
| `unknown` | A check that decides could not be made |

| Field of `fix` | Holds |
|---|---|
| `name`, `type`, `value` | The record |
| `replaces` | The records at that name that have to go |
| `found_at` | The wrong name at which the same record is published now |
| `only_if_known` | An address. The record is right only when this server may send for the domain |
| `first_record` | `true` when the domain has no SPF record yet, so that its other servers have to be added |

## A domain

With `--domain`: `result`, `domain`, `spf` (`result`, `record`, `lookups`, `reason`), `dmarc` (`result`, `domain`, `record`, `policy`, `several`, `reason`) and `dkim`, which is always `unknown`. The `result` of `spf` and `dmarc` is `found`, `none`, `wrong` or `unknown`.
