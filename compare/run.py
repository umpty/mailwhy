"""Compares mailwhy with mail-auth, mailauth, pyspf and dkimpy on generated messages, and tries every
record that mailwhy proposes with the first two.

It fails when mailwhy stands alone with a result, and when mailauth, which follows the standards most
closely, refuses a message with the proposed record in place."""

import argparse
import base64
import collections
import concurrent.futures
import json
import subprocess
import sys
import tempfile

import dkim
import spf

from cases import Maker
from names import serve

PROVEN = ("pass",)


def lines(command, cases):
    text = "\n".join(json.dumps(case) for case in cases) + "\n"
    done = subprocess.run(command, input=text, capture_output=True, text=True, check=True)
    found = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(found) == len(cases), f"{command}: {len(found)} of {len(cases)}"
    return {one["number"]: one for one in found}


def libraries(cases):
    return {
        "mail-auth": lines(["mailwhy-compare"], cases),
        "mailauth": lines(["node", "mailauth.mjs"], cases),
    }


def python(case):
    message = base64.b64decode(case["message"])
    result = spf.query(case["client"], case["sender"], case["helo"], receiver="receiver.test", timeout=20)
    found = {"spf": result.check()[0]}
    count = message.partition(b"\r\n\r\n")[0].lower().count(b"dkim-signature:")
    proven = 0
    for index in range(count):
        try:
            proven += dkim.DKIM(message).verify(index)
        except (dkim.DKIMException, ValueError, KeyError, IndexError):
            pass
    found["dkim"] = proven
    try:
        found["arc"] = (dkim.arc_verify(message)[0] or b"none").decode()
    except (dkim.DKIMException, ValueError, KeyError, IndexError):
        found["arc"] = "fail"
    return found


def mailwhy(case):
    command = [
        "mailwhy", "--json", "--reveal-sender", "--server", "127.0.0.1", "--client", case["client"],
        "--helo", case["helo"], "--sender", case["sender"], "-",
    ]
    done = subprocess.run(command, input=base64.b64decode(case["message"]), capture_output=True)
    if done.returncode not in (0, 1, 3):
        sys.exit(f"case {case['number']}: exit {done.returncode}: {done.stderr.decode()}")
    found = json.loads(done.stdout)
    assert done.returncode == {"pass": 0, "fail": 1, "unknown": 3}[found["result"]], case["number"]
    return found


def short(found):
    return {
        "spf": found["spf"]["result"],
        "dkim": sum(one["result"] == "pass" for one in found["dkim"]),
        "arc": found["arc"]["result"],
        "dmarc": found["dmarc"]["result"] if found["dmarc"] else "none",
        "policy": applied(found["dmarc"] or {}),
    }


def applied(dmarc):
    """The policy that a receiver applies, which is one step lower for a record in test mode."""
    policy = dmarc.get("policy") or ""
    if dmarc.get("testing"):
        return {"reject": "quarantine", "quarantine": "none"}.get(policy, policy)
    return policy


def main():
    options = argparse.ArgumentParser()
    options.add_argument("--cases", type=int, default=2000)
    options.add_argument("--seed", type=int, default=1)
    options.add_argument("--show", type=int, default=5)
    options = options.parse_args()
    maker = Maker(options.seed)
    cases = [maker.make(number) for number in range(options.cases)]
    serve(maker.zone)
    with open("/etc/resolv.conf", "w") as file:
        file.write("nameserver 127.0.0.1\n")
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        ours = dict(zip((case["number"] for case in cases), pool.map(mailwhy, cases)))
    others = libraries(cases)
    others["python"] = {case["number"]: python(case) for case in cases}
    differ = compare(cases, ours, others, options.show)
    wrong = try_fixes(maker.zone, cases, ours, options.show)
    causes = collections.Counter((one["cause"], one["fix"] is not None) for one in ours.values())
    for (cause, fixed), count in sorted(causes.items(), key=str):
        print(f"{count:6} {cause} {'with a record' if fixed else ''}")
    sys.exit(1 if differ or wrong else 0)


def compare(cases, ours, others, show):
    alone = 0
    for check in ("spf", "dkim", "arc", "dmarc", "policy"):
        kinds = collections.defaultdict(list)
        agreed = 0
        for case in cases:
            number = case["number"]
            mine = short(ours[number])[check]
            theirs = {name: found[number][check] for name, found in others.items() if check in found[number]}
            if check == "policy" and mine == "":
                continue
            if all(their == mine for their in theirs.values()):
                agreed += 1
                continue
            kinds[(mine, tuple(theirs.items()))].append(number)
        print(f"{check}: {agreed} of {len(cases)} the same everywhere")
        for (mine, theirs), numbers in sorted(kinds.items(), key=lambda kind: -len(kind[1])):
            nobody = all(their != mine for _, their in theirs)
            alone += len(numbers) if nobody else 0
            mark = "ALONE" if nobody else "     "
            print(f"  {mark} {len(numbers):5} mailwhy {mine}, {', '.join(f'{n} {t}' for n, t in theirs)}: {numbers[:show]}")
    return alone


def try_fixes(zone, cases, ours, show):
    """Puts every proposed record in place and asks the libraries whether the message passes now."""
    changed = json.loads(json.dumps(zone))
    fixed = [case for case in cases if ours[case["number"]]["fix"]]
    chosen = {}
    for case in fixed:
        fix = ours[case["number"]]["fix"]
        entry = changed.setdefault(fix["name"], {})
        texts = entry.setdefault("TXT", [])
        if fix["value"].startswith("v=spf1"):
            texts[:] = [text for text in texts if not text.lower().startswith("v=spf1")]
        else:
            texts.clear()
        texts.append(fix["value"])
        chosen[case["number"]] = fix
    serve(changed, 53, "127.0.0.2")
    with open("/etc/resolv.conf", "w") as file:
        file.write("nameserver 127.0.0.2\n")
    with tempfile.NamedTemporaryFile("w", suffix=".mjs", dir=".") as script:
        with open("mailauth.mjs") as source:
            script.write(source.read().replace("127.0.0.1", "127.0.0.2"))
        script.flush()
        found = {
            "mail-auth": lines(["mailwhy-compare"], fixed),
            "mailauth": lines(["node", script.name], fixed),
        }
    refused = collections.Counter()
    for case in fixed:
        number = case["number"]
        policy = ours[number]["dmarc"]["policy"] or chosen[number]["name"].startswith("_dmarc.")
        for name, results in found.items():
            result = results[number]
            good = result["dmarc"] == "pass" if policy else result["dkim"] or result["spf"] == "pass"
            if not good:
                refused[name] += 1
                if refused[name] <= show:
                    print(f"  {name} refuses {number}: {result}, {chosen[number]}")
    print(f"records: {len(fixed)} proposed, refused by {dict(refused)}")
    return refused["mailauth"]


if __name__ == "__main__":
    main()
