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

from cases import STRANGER, Maker
from names import serve
from zone import check, texts
from zone import serve as load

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
    command = ["mailwhy", "--json", "--reveal-sender", "--server", "127.0.0.1", "-"]
    if case["given"]:
        command[1:1] = ["--client", case["client"], "--helo", case["helo"], "--sender", case["sender"]]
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
    options.add_argument("--only", type=int, nargs="*", help="Look only at these numbers of the seed")
    options = options.parse_args()
    maker = Maker(options.seed)
    cases = [maker.make(number) for number in range(options.cases)]
    if options.only:
        cases = [case for case in cases if case["number"] in options.only]
    serve(maker.zone)
    with open("/etc/resolv.conf", "w") as file:
        file.write("nameserver 127.0.0.1\n")
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        ours = dict(zip((case["number"] for case in cases), pool.map(mailwhy, cases)))
    others = libraries(cases)
    others["python"] = {case["number"]: python(case) for case in cases}
    wrong = believed(cases, ours, options.show)
    differ = compare(cases, ours, others, options.show)
    wrong += try_fixes(maker.zone, cases, ours, options.show)
    causes = collections.Counter((one["cause"], one["fix"] is not None) for one in ours.values())
    for (cause, fixed), count in sorted(causes.items(), key=str):
        print(f"{count:6} {cause} {'with a record' if fixed else ''}")
    sys.exit(1 if differ or wrong else 0)


def believed(cases, ours, show):
    """Whether the client that was found is the real one, and the advice for a stranger has a condition."""
    wrong = collections.defaultdict(list)
    counts = collections.Counter()
    for case in cases:
        one = ours[case["number"]]
        client = one["client"]["address"]
        proven = any(signature["counts"] for signature in one["dkim"])
        if not case["given"]:
            counts["found" if client else "left open"] += 1
            if client not in (None, case["client"]):
                wrong["believes another client"].append(case["number"])
            if case["certain"] and client is None:
                wrong["does not find the client"].append(case["number"])
            if client is None and not proven and one["result"] != "unknown":
                wrong["gives a result without a client"].append(case["number"])
        if one["result"] == "pass" and case["client"] == STRANGER and not proven:
            if not one["spf"]["counts"] or one["spf"]["everybody"]:
                wrong["proves a stranger"].append(case["number"])
        fix = one["fix"]
        if fix and one["result"] != "pass" and not (fix["only_if_known"] or fix["only_if_sent"]):
            wrong["proposes a record without a condition"].append(case["number"])
    print(f"client: {dict(counts)}")
    for what, numbers in wrong.items():
        print(f"  WRONG {len(numbers):5} {what}: {numbers[:show]}")
    return sum(map(len, wrong.values()))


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
            if check in ("spf", "dmarc") and "unknown" in (mine, short(ours[number])["spf"]):
                # Without a client there is nothing to compare.
                agreed += 1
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
    check(zone, {}, "the generator")
    changed = json.loads(json.dumps(zone))
    strings = {}
    fixed = [case for case in cases if ours[case["number"]]["fix"]]
    chosen = {}
    # A record that let everybody pass before is not made worse by an added server.
    before = {case["number"]: passing(ours[case["number"]]["fix"]["name"]) for case in fixed}
    for case in fixed:
        fix = ours[case["number"]]["fix"]
        entry = changed.setdefault(fix["name"], {})
        known = entry.setdefault("TXT", [])
        known[:] = [text for text in known if text not in fix["replaces"]]
        known.append(fix["value"])
        strings[(fix["name"], fix["value"])] = fix["strings"]
        chosen[case["number"]] = fix
    load(changed, strings)
    for number, fix in chosen.items():
        if fix["value"].encode() not in texts(fix["name"]):
            raise SystemExit(f"NSD does not give the record of {number} back: {fix}")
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
    everybody = [
        number
        for number, fix in chosen.items()
        if fix["value"].startswith("v=spf1") and passing(fix["name"]) - before[number]
    ]
    print(f"records: {len(fixed)} proposed, taken by NSD, refused by {dict(refused)}, for everybody {everybody[:show]}")
    return refused["mailauth"] + len(everybody)


def passing(name):
    """The addresses that pass for any sender at this name."""
    probes = ("8.8.8.8", "77.77.77.77", "200.100.50.25", "2a00:1450::1", "2600::1")
    sender = f"someone@{name}"
    return {probe for probe in probes if spf.query(probe, sender, "probe.test", timeout=20).check()[0] == "pass"}


if __name__ == "__main__":
    main()
