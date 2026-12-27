"""Runs the test suite of the SPF standard (RFC 7208) against mailwhy."""

import json
import subprocess
import sys
import tempfile

import yaml


def quoted(value):
    pieces = value if isinstance(value, list) else [value]
    text = "".join(str(piece) for piece in pieces).encode("utf-8", "surrogateescape")
    shown = "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else f"\\{b:03}" for b in text)
    return f'"{shown}"'


def zone(names):
    lines = ["* !nxdomain"]
    for name, entries in (names or {}).items():
        name = name.rstrip(".").lower().replace(" ", "\\032")
        own_text = any(isinstance(entry, dict) and "TXT" in entry for entry in entries)
        kinds = set()
        for entry in entries:
            if entry == "TIMEOUT":
                missing = [kind for kind in ("TXT", "A", "AAAA", "MX", "PTR") if kind not in kinds]
                lines += [f"{name} {kind} !timeout" for kind in missing]
                kinds.update(missing)
                continue
            for kind, value in entry.items():
                if kind == "SPF":
                    if own_text:
                        continue
                    kind = "TXT"
                if value == "NONE":
                    # The old record type is there and TXT is not.
                    if "TIMEOUT" in entries:
                        continue
                    value = "!nodata"
                elif kind == "TXT":
                    value = quoted(value)
                elif kind == "MX":
                    value = f"{value[0]} {value[1] or '.'}"
                elif kind in ("PTR", "CNAME"):
                    value = value or "."
                kinds.add(kind)
                lines.append(f"{name} {kind} {value}")
        lines += [f"{name} {kind} !nodata" for kind in ("TXT", "A", "AAAA", "MX", "PTR") if kind not in kinds and "CNAME" not in kinds]
    return "\n".join(lines) + "\n"


def main():
    with open(sys.argv[1]) as file:
        suites = list(yaml.safe_load_all(file))
    good, wrong, skipped = 0, 0, []
    for suite in suites:
        with tempfile.NamedTemporaryFile("w", suffix=".dns") as names:
            names.write(zone(suite.get("zonedata")))
            names.flush()
            for name, test in suite["tests"].items():
                command = [
                    "mailwhy", "--json", "--reveal-sender", "--dns", names.name, "--client", test["host"],
                    f"--sender={test['mailfrom'] or '<>'}", "-",
                ]
                if test.get("helo"):
                    command.insert(1, f"--helo={test['helo']}")
                done = subprocess.run(command, input=b"From: a@a.test\n\nx\n", capture_output=True)
                if done.returncode == 2:
                    skipped.append(f"{name} ({done.stderr.decode().splitlines()[0]})")
                    continue
                if done.returncode == 3 and not done.stdout:
                    print(f"{name}: {done.stderr.decode()}")
                    wrong += 1
                    continue
                found = json.loads(done.stdout)["spf"]
                result = {"unknown": "temperror"}.get(found["result"], found["result"])
                expected = test["result"] if isinstance(test["result"], list) else [test["result"]]
                if result in expected:
                    good += 1
                else:
                    wrong += 1
                    print(f"{name}: {result}, expected {' or '.join(expected)} ({found['reason']})")
    print(f"{good} as the standard asks, {wrong} not, {len(skipped)} not possible: {'; '.join(skipped)}")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
