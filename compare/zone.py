"""Loads records in NSD, a name server that refuses what DNS does not allow."""

import pathlib
import subprocess
import time

from dnslib import QTYPE, DNSRecord

PLACE = pathlib.Path("/tmp/nsd")
HEAD = """. 60 IN SOA ns.test. nobody.test. 1 3600 600 86400 60
. 60 IN NS ns.test.
ns.test. 60 IN A 127.0.0.2
"""


def quoted(text):
    return '"' + "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else f"\\{b:03}" for b in text) + '"'


def write(zone, strings):
    """The zone as a file. A value in `strings` is written in the pieces that mailwhy gave for it."""
    lines = [HEAD]
    for name, entry in zone.items():
        for kind, values in entry.items():
            for value in values:
                if kind == "TXT":
                    raw = value.encode()
                    pieces = [piece.encode() for piece in strings.get((name, value), [])]
                    pieces = pieces or [raw[i : i + 255] for i in range(0, len(raw), 255)] or [b""]
                    value = " ".join(quoted(piece) for piece in pieces)
                lines.append(f"{name}. 60 IN {kind} {value}\n")
    return "".join(lines)


def check(zone, strings, whose):
    PLACE.mkdir(exist_ok=True)
    file = PLACE / "zone"
    file.write_text(write(zone, strings))
    checked = subprocess.run(["nsd-checkzone", ".", file], capture_output=True, text=True)
    if checked.returncode:
        raise SystemExit(f"NSD does not take the records of {whose}:\n{checked.stdout[-3000:]}{checked.stderr[-3000:]}")
    return file


def serve(zone, strings, address="127.0.0.2"):
    file = check(zone, strings, "mailwhy")
    config = PLACE / "nsd.conf"
    config.write_text(
        f"server:\n  ip-address: {address}\n  username: \"\"\n  zonesdir: \"{PLACE}\"\n  database: \"\"\n"
        f"  pidfile: \"{PLACE}/pid\"\n  xfrdfile: \"{PLACE}/xfrd\"\n  zonelistfile: \"{PLACE}/list\"\n"
        "  server-count: 1\n  rrl-ratelimit: 0\n  hide-version: yes\nremote-control:\n  control-enable: no\n"
        f"zone:\n  name: \".\"\n  zonefile: \"{file}\"\n"
    )
    subprocess.Popen(["nsd", "-d", "-c", config], stdout=subprocess.DEVNULL)
    for _ in range(100):
        try:
            if texts("ns.test", address, "A"):
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise SystemExit("NSD does not answer")


def texts(name, address="127.0.0.2", kind="TXT"):
    reply = DNSRecord.parse(DNSRecord.question(name, kind).send(address, 53, tcp=True, timeout=5))
    found = [record.rdata for record in reply.rr if record.rtype == getattr(QTYPE, kind)]
    return [b"".join(one.data) for one in found] if kind == "TXT" else found
