"""A name server that answers from a file: name -> {type: [values]}, or "timeout" or "servfail"."""

import json
import sys

from dnslib import AAAA, CNAME, MX, PTR, QTYPE, RCODE, RR, TXT, A
from dnslib.server import BaseResolver, DNSServer


def data(kind, value):
    if kind == "TXT":
        raw = value.encode("utf-8")
        return TXT([raw[i : i + 255] for i in range(0, len(raw), 255)] or [b""])
    if kind == "MX":
        preference, name = value.split()
        return MX(name, int(preference))
    return {"A": A, "AAAA": AAAA, "PTR": PTR, "CNAME": CNAME}[kind](value)


class Zone(BaseResolver):
    def __init__(self, zone):
        self.zone = zone
        self.parents = set()
        for name in zone:
            labels = name.split(".")
            self.parents.update(".".join(labels[i:]) for i in range(1, len(labels)))

    def resolve(self, request, handler):
        reply = request.reply()
        reply.header.ra = 1
        name = str(request.q.qname).rstrip(".").lower()
        kind = QTYPE[request.q.qtype]
        for _ in range(9):
            entry = self.zone.get(name)
            if entry is None:
                if name not in self.parents:
                    reply.header.rcode = RCODE.NXDOMAIN
                return reply
            if entry in ("timeout", "servfail"):
                reply.header.rcode = RCODE.SERVFAIL
                return reply
            if "CNAME" in entry and kind != "CNAME":
                target = entry["CNAME"][0]
                reply.add_answer(RR(name, QTYPE.CNAME, rdata=CNAME(target), ttl=60))
                name = target.rstrip(".").lower()
                continue
            for value in entry.get(kind, []):
                reply.add_answer(RR(name, request.q.qtype, rdata=data(kind, value), ttl=60))
            return reply
        return reply


def serve(zone, port=53, address="127.0.0.1"):
    resolver = Zone(zone)
    for tcp in (False, True):
        DNSServer(resolver, port=port, address=address, tcp=tcp, logger=Quiet()).start_thread()


class Quiet:
    def __getattr__(self, name):
        return lambda *_: None


if __name__ == "__main__":
    import threading

    with open(sys.argv[1]) as file:
        serve(json.load(file), int(sys.argv[2]) if len(sys.argv) > 2 else 53, "0.0.0.0")
    threading.Event().wait()
