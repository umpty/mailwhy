"""Makes messages with every kind of fault, each with the DNS it needs, from one seed."""

import base64
import random

import dkim
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

SELECTOR = "s1"
CLIENT = "203.0.113.9"
CLIENT_SIX = "2001:db8:9::9"
# Nobody allows this one, except for a record that allows too much.
STRANGER = "192.0.2.66"
DATE = "Mon, 1 Dec 2025 10:00:05 +0000"


def rsa_key(bits):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return b"rsa-sha256", private, base64.b64encode(public).decode()


def edwards_key():
    key = ed25519.Ed25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    private = key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return b"ed25519-sha256", base64.b64encode(private), base64.b64encode(public).decode()


class Maker:
    def __init__(self, seed):
        self.random = random.Random(seed)
        self.keys = [rsa_key(2048), rsa_key(2048), rsa_key(1024), edwards_key()]
        self.short = rsa_key(768) if self._can_be_short() else None
        self.zone = {}
        for client, kind in ((CLIENT, "A"), (CLIENT_SIX, "AAAA")):
            self.add(pointer(client), "PTR", "mail.shared.test.")
            self.add("mail.shared.test", kind, client)

    @staticmethod
    def _can_be_short():
        try:
            rsa_key(768)
        except ValueError:
            return False
        return True

    def add(self, name, kind, value):
        entry = self.zone.setdefault(name.lower(), {})
        if isinstance(entry, dict):
            entry.setdefault(kind, []).append(value)

    def pick(self, *choices):
        return self.random.choice(choices)

    def make(self, number):
        suffix = self.pick("test", "test", "test", "co.uk")
        case = Case(self, number, f"c{number}.{suffix}", f"p{number}.test")
        return case.build()


class Case:
    def __init__(self, maker, number, own, provider):
        self.maker = maker
        self.pick = maker.pick
        self.random = maker.random
        self.number = number
        self.own = own
        self.provider = provider
        self.client = self.pick(CLIENT, CLIENT, CLIENT, CLIENT_SIX, STRANGER)
        self.helo = f"mail.{provider}"

    def build(self):
        pick = self.pick
        self.author = pick(self.own, self.own, f"news.{self.own}", f"a.b.{self.own}")
        self.sender = pick(self.author, self.own, f"bounce.{self.own}", f"bounce.{self.provider}")
        self.spf(self.sender)
        self.dmarc()
        message = self.message()
        for _ in range(pick(0, 1, 1, 1, 2)):
            message = self.sign(message)
        message = self.change(message)
        if self.random.random() < 0.3:
            message = self.forward(message)
        head, certain, forged = self.received()
        message = head.encode() + message
        return {
            "certain": certain,
            "forged": forged,
            "given": self.random.random() < 0.5,
            "number": self.number,
            "message": base64.b64encode(message).decode(),
            "client": self.client,
            "helo": self.helo,
            "sender": f"user.name@{self.sender}",
            "author": self.author,
        }

    def received(self):
        """The fields that the receiver put on top, and whether they show the client for certain."""
        client, helo, by = self.client, self.helo, "mx.receiver.test"
        shown = f"IPv6:{client}" if ":" in client else client
        outside = f"Received: from {helo} (unknown [{shown}])\r\n\tby {by} (Postfix) with ESMTPS id 1; {DATE}\r\n"
        own = [
            # Certain: the step from outside is on top, or below what cannot be from outside.
            (outside, True),
            (f"Received: from {by} by {by} with LMTP id 2; {DATE}\r\n{outside}", True),
            (f"Received: by 2002:a05:7010:1::1 with SMTP id 3; {DATE}\r\n{outside}", True),
            (f"Received: from {client} (EHLO {helo})\r\n by 10.1.2.3 with SMTPs; {DATE}\r\n", True),
            (
                "Received: from DB1PEPF01.eurprd01.prod.outlook.com (2603:10a6:208::1) by\r\n"
                f" VI1PR01.eurprd01.prod.outlook.com with HTTPS; {DATE}\r\n"
                f"Authentication-Results: spf=none (sender IP is {client}) smtp.mailfrom=x.test\r\n"
                f"Received: from {helo} ({client}) by DB1PEPF01.mail.protection.outlook.com (10.1.2.3)\r\n"
                f" with Microsoft SMTP Server id 15.20; {DATE}\r\n", True,
            ),
            (f"Received: from 10.197.33.12 by atlas.mail.yahoo.com with HTTPS; {DATE}\r\n"
             f"Received: from {client} (EHLO {helo}) by 10.197.33.12 with SMTPs; {DATE}\r\n", True),
            (f"Received: from pop.receiver.test (pop.receiver.test [203.0.113.50]) by localhost with POP3 (getmail 6.18); {DATE}\r\n{outside}", True),
            # Not certain: a stranger can be the client in each of these.
            (f"Received: from {helo} (unknown [172.17.0.1]) by {by} (Postfix) with ESMTP; {DATE}\r\n", False),
            (f"Received: from {helo} by {by} with ESMTP; {DATE}\r\n", False),
            (f"Received: from localhost (localhost [127.0.0.1]) by {by} with ESMTP; {DATE}\r\n", False),
            (f"Received: from {helo} (vps.receiver.test [{shown}]) by {by} with ESMTP; {DATE}\r\n", False),
            (f"Received: from x([{CLIENT}]) (unknown [{shown}]) by {by} with ESMTP; {DATE}\r\n", None),
        ]
        # The message began on the receiver's own machine, or between its own servers, and what a
        # stranger wrote below is never the client.
        began = [
            f"Received: by {by} (Postfix, from userid 33) id DD6EB24733B; {DATE}\r\n",
            f"Received: (qmail 4711 invoked by uid 33); {DATE}\r\n",
            f"Received: (from www@localhost) by {by} (8.15.2/8.15.2/Submit) id 5B1A; {DATE}\r\n",
            f"Received: from www-data by {by} with local (Exim 4.96) id 1x; {DATE}\r\n",
            "Received: from AM0PR01.eurprd01.prod.outlook.com (2603:10a6:208::1) by "
            f"VI1PR01.eurprd01.prod.outlook.com with HTTPS; {DATE}\r\n"
            f"Received-SPF: pass client-ip={CLIENT}\r\n"
            f"Received: from {helo} ({CLIENT}) by nonsense.test with ESMTP; {DATE}\r\n",
        ]
        began_here = self.random.random() < 0.15
        if began_here:
            head, certain = self.pick(*began), False
        else:
            head, certain = self.pick(*own)
        lines = [
            f"Received: from {helo} ({helo} [{CLIENT}]) by {by} (Postfix) with ESMTPS id 4; {DATE}\r\n",
            f"Received-SPF: pass client-ip={CLIENT}; helo={helo}\r\n",
            f"Authentication-Results: {by}; spf=pass (sender IP is {CLIENT}); dmarc=pass\r\n",
            f"Received: from {helo} ([10.0.0.1]) by {by} with LMTP id 5; {DATE}\r\n",
        ]
        below = "".join(self.pick(*lines) for _ in range(self.pick(1, 1, 2, 3) if began_here else self.pick(0, 1, 2, 3)))
        return f"Return-Path: <user.name@{self.sender}>\r\n{head}{below}", certain, began_here

    def message(self):
        lines = [
            f"From: {self.pick('Shop', '\"Shop, the\"', '')} <shop@{self.author}>",
            "To: You <you@receiver.test>",
            f"Subject: {self.pick('An order', 'An  order  with\t space', 'Order\r\n folded over\r\n\tlines')}",
            "Date: Mon, 01 Dec 2025 10:00:00 +0000",
            f"Message-ID: <{self.number}@{self.author}>",
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=utf-8",
        ]
        if self.random.random() < 0.1:
            lines.append("To: Second <second@receiver.test>")
        body = self.pick(
            "Hello,\r\n\r\nyour order is on its way.\r\n",
            "Hello  you \t \r\n\r\n\r\n",
            "",
            "\r\n\r\n",
            "no line end",
            " leading\r\n.\r\n..dots\r\nFrom here\r\n\r\n",
            "gr\u00fc\u00dfe\r\n" * 40,
        )
        return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()

    # SPF

    def term(self, depth):
        pick, add = self.pick, self.maker.add
        name = f"t{self.random.randrange(10**9)}.{self.own}"
        network = pick("203.0.113.0/24", "198.51.100.0/24", "203.0.113.9", "203.0.113.8/31", "192.0.2.1")
        network_six = pick("2001:db8:9::/48", "2001:db8:1::/48", "2001:db8:9::9")
        kind = pick("ip4", "ip4", "ip6", "a", "mx", "include", "include", "exists", "ptr", "macro", "odd")
        sign = pick("", "", "", "", "+", "-", "~", "?")
        if kind == "ip4":
            return f"{sign}ip4:{network}"
        if kind == "ip6":
            return f"{sign}ip6:{network_six}"
        if kind in ("a", "mx"):
            host = name
            size = pick("", "", "/24", "//64", "/28//48", "/0")
            if kind == "mx":
                host = f"h.{name}"
                add(name, "MX", f"10 {host}.")
                if pick(True, False):
                    add(name, "MX", f"5 other.{name}.")
            if self.random.random() < 0.85:
                add(host, "A", pick("203.0.113.9", "203.0.113.70", "198.51.100.4"))
                add(host, "AAAA", pick("2001:db8:9::9", "2001:db8:9::77", "2001:db8:4::4"))
            return f"{sign}{kind}:{name}{size}"
        if kind == "include":
            if depth < 3 and self.random.random() < 0.93:
                self.record(name, depth + 1)
            return f"{sign}include:{name}"
        if kind == "exists":
            if pick(True, False):
                add(name, "A", "127.0.0.2")
            return f"{sign}exists:{name}"
        if kind == "ptr":
            return f"{sign}ptr:{pick('shared.test', self.own)}"
        if kind == "macro":
            text, value = pick(
                ("%{ir}.%{v}", self.reversed()),
                ("%{d2}", None),
                ("%{o}.x", f"{self.sender}.x"),
                ("%{h}", self.helo),
                ("%{l}", "user.name"),
                ("%{lr}.%{l1r}", "name.user.user"),
                ("%{L-}.%{H2}", None),
            )
            if value:
                add(f"{value}.{name}", "A", "127.0.0.2")
            return f"{sign}{pick('exists', 'a')}:{text}.{name}"
        return pick(
            "a:nodots", "ip4:203.0.113", "ip4:203.0.113.0/33", "ip4:203.0.113.0/024", "ipv4:203.0.113.9",
            "include:", "include:x..y.test", "unknown", "unknown=modifier", "exp=why.test", "a:%{x}.test",
            "ip6:203.0.113.9", "all.", "ALL", "IP4:203.0.113.9", "a/24/24", "a//129", "include:a.test/24",
            "un.known-x_y=%{d}", "bad=%{", "mx:", "exists", "ptr", "a", "mx", "x:y.test",
        )

    def reversed(self):
        if ":" in self.client:
            digits = "20010db8" + "0009" + "0" * 16 + "0009"
            return ".".join(reversed(digits)) + ".ip6"
        return ".".join(reversed(self.client.split("."))) + ".in-addr"

    def record(self, name, depth):
        count = self.pick(0, 1, 1, 2, 2, 3, 4) if self.random.random() < 0.95 else 9
        terms = [self.term(depth) for _ in range(count)]
        end = self.pick("-all", "~all", "?all", "", "redirect", "+all" if depth else "-all")
        if end == "redirect":
            target = f"r{self.random.randrange(10**9)}.{self.own}"
            if depth < 3 and self.random.random() < 0.9:
                self.record(target, depth + 1)
            end = f"redirect={target}"
        space = self.pick(" ", " ", " ", "  ")
        text = space.join(["v=spf1", *terms, end]).rstrip(" ") if end else space.join(["v=spf1", *terms])
        self.maker.add(name, "TXT", text)

    def alias(self, name):
        """Another owner has the record, and this name leads to it."""
        target = f"v{self.random.randrange(10**9)}.vendor.test"
        self.maker.add(name, "CNAME", f"{target}.")
        return target

    def spf(self, name):
        if name.startswith("bounce.") and self.random.random() < 0.2:
            name = self.alias(name)
        fate = self.random.random()
        self.maker.add(name, "TXT", "some-other-text=1")
        if fate < 0.12:
            for text in self.damaged_spf():
                self.maker.add(name, "TXT", text)
        elif fate < 0.4:
            good = self.pick("ip4:203.0.113.9 ip6:2001:db8:9::9", f"include:list.{self.provider}")
            self.maker.add(f"list.{self.provider}", "TXT", "v=spf1 ip4:203.0.113.0/24 ip6:2001:db8:9::/48 -all")
            self.maker.add(name, "TXT", f"v=spf1 {good} {self.pick('-all', '~all')}")
        elif fate < 0.9:
            self.record(name, 0)
        elif fate < 0.95:
            self.record(name, 0)
            self.record(name, 0)
        host = f"mail.{self.provider}"
        self.maker.add(host, "A", CLIENT)
        self.maker.add(host, "AAAA", CLIENT_SIX)

    def damaged_spf(self):
        """Records with a mistake that people make, for a client that they were meant to allow."""
        good = f"ip4:{CLIENT} ip6:{CLIENT_SIX}"
        gone = f"gone{self.random.randrange(10**9)}.{self.own}"
        everybody = self.pick("+all", "all", "ip4:0.0.0.0/0 ip6:::/0 -all", "ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all")
        return self.pick(
            [f"v=spf1 ipv4:{CLIENT} {everybody}"], [f"v=spf1 include:{gone} {everybody}"],
            [f"v=spf1 {good} {everybody}", f"v=spf1  {good} {everybody}"], [f"v=spf1 {everybody}"],
            [f"v=spf1 ipv4:{CLIENT} ip4:192.0.0.0/8 -all"],
            [f"v=spf1 {good} -all", "v=spf1 mx ~all"], [f"v=spf1 {good} -all", f"v=spf1 {good} -all"],
            [f"v=spf1 {good} -all", "v=spf1 -ip4:192.0.2.1 a ?all"],
            [f"v=spf1 ipv4:{CLIENT} ipv6:{CLIENT_SIX} -all"], [f"v=spf1 ip4={CLIENT} ip6={CLIENT_SIX} -all"],
            [f"v=spf1 ip4: {CLIENT} ip6: {CLIENT_SIX} -all"], [f"v=spf1 {good} \u2013all"],
            [f"v=spf1, {good}, -all"], [f'"v=spf1 {good} -all"'], [f"spf1 {good} -all"],
            [f" v=spf1 {good} -all"], [f"v=spf1 {good} all-"], [f"v=spf1 {CLIENT} {CLIENT_SIX} -all"],
            [f"v=spf1 include:{gone} {good} -all"], [f"v=spf1 {good} redirect={gone}"],
            [f"v=spf1 ip4:{CLIENT_SIX} ip6:{CLIENT} -all"], [f"v=spf1 ip4:mail.{self.provider} -all"],
            ["v=spf1 " + f"a:mail.{self.provider} " * 11 + "-all"], ["v=spf1 " + "a:mail.shared.test " * 11 + f"{good} -all"],
        )

    # DMARC

    def dmarc(self):
        names = [self.author]
        if self.author != self.own:
            names.append(self.own)
        for name in names:
            if self.random.random() < 0.65:
                place = f"_dmarc.{name}"
                if self.random.random() < 0.1:
                    place = self.alias(place)
                self.maker.add(place, "TXT", self.policy())
                if self.random.random() < 0.05:
                    self.maker.add(place, "TXT", self.policy())
        if self.random.random() < 0.5:
            self.maker.add(self.author, "A", CLIENT)

    def policy(self):
        pick = self.pick
        if self.random.random() < 0.08:
            return pick(
                "v=dmarc1; p=none", "V=DMARC1; p=none", "p=none; v=DMARC1", "v=DMARC1", "v=DMARC1; p=block",
                "v=DMARC1; p=block; rua=mailto:a@b.test", "v=DMARC1; sp=reject", "v=DMARC1; p=none; sp=x",
                " v=DMARC1; p=none", "v = DMARC1 ; p = none", "v=DMARC1 p=none", "v=DMARC1; p=REJECT; ADKIM=S",
            )
        tags = [f"p={pick('none', 'quarantine', 'reject')}"]
        for tag, values, chance in (
            ("sp", ("none", "reject"), 0.2), ("np", ("none", "reject"), 0.2), ("adkim", ("r", "s"), 0.3),
            ("aspf", ("r", "s"), 0.3), ("t", ("y", "n"), 0.1), ("psd", ("y", "n", "u"), 0.12),
            ("pct", ("50",), 0.1), ("rua", ("mailto:reports@b.test",), 0.3),
        ):
            if self.random.random() < chance:
                tags.append(f"{tag}={pick(*values)}")
        return pick("; ", ";", " ; ").join(["v=DMARC1", *tags]) + pick("", ";")

    # DKIM

    def key_record(self, algorithm, public, short):
        kind = "ed25519" if algorithm.startswith(b"ed") else "rsa"
        whole = f"v=DKIM1; k={kind}; p={public}"
        if self.random.random() < 0.75:
            return [whole]
        wrong = next(key[2] for key in self.maker.keys if key[0] == algorithm and key[2] != public) \
            if kind == "rsa" else base64.b64encode(b"\x07" * 32).decode()
        return self.pick(
            [], [f"p={public}"] , [f"v=DKIM1; k={kind}; p="], [f"v=DKIM1; k={kind}; p={wrong}"],
            [f"v=DKIM1; k={kind}; t=s; p={public}"], [f"v=DKIM1; k={kind}; t=y; p={public}"],
            [f"v=DKIM1; k={kind}; h=sha1; p={public}"], [f"v=DKIM1; k={kind}; h=sha1:sha256; p={public}"],
            [f"v=DKIM1; k={kind}; s=tlsrpt; p={public}"], [f"v=DKIM1; k={kind}; s=email:x; p={public}"],
            [f"k={kind}; v=DKIM1; p={public}"], [f"v=DKIM2; k={kind}; p={public}"],
            [f"v=DKIM1; k=other; p={public}"], [f"v=DKIM1; k={kind}; p={public[:60]}"],
            [f"v=DKIM1; k={kind}; p={public[:20]} {public[20:]}; n=note"], [f"v=DKIM1 ; k = {kind} ; p = {public} ;"],
            [f"v=DKIM1; k={kind}; p={public}; p={public}"], ["v=spf1 -all"], [public], [f"p:{public}"],
            [f"v=DKIM1, k={kind}, p={public}"], [f'"v=DKIM1; k={kind}; " "p={public}"'],
            [f"v=DKIM1\\; k={kind}\\; p={public}"], [f"v=DKIM1; k={'rsa' if kind != 'rsa' else 'ed25519'}; p={public}"],
            [f"v=DKIM1; k={kind}; p=-----BEGIN PUBLIC KEY-----{public}-----END PUBLIC KEY-----"],
            [f"v=DKIM1; k={kind}; p={wrong}", whole],
        )

    def sign(self, message):
        pick = self.pick
        short = self.maker.short is not None and self.random.random() < 0.05
        algorithm, private, public = self.maker.short if short else pick(*self.maker.keys)
        domain = pick(self.author, self.own, self.own, f"mail.{self.own}", self.provider)
        selector = f"{SELECTOR}{self.random.randrange(10**9)}"
        fields = pick(
            None, [b"from", b"to", b"subject", b"date"], [b"from", b"from", b"to", b"to", b"subject", b"subject"],
            [b"from"],
        )
        signature = dkim.DKIM(message, signature_algorithm=algorithm).sign(
            selector.encode(), domain.encode(), private,
            canonicalize=(pick(b"simple", b"relaxed"), pick(b"simple", b"relaxed")),
            identity=pick(None, None, f"@{domain}".encode(), f"x@sub.{domain}".encode()),
            include_headers=fields, length=self.random.random() < 0.15,
        )
        own = f"{selector}._domainkey.{domain}"
        aliased = self.random.random() < 0.1
        if aliased:
            own = self.alias(own)
        for record in self.key_record(algorithm, public, short):
            name = own
            if not aliased and self.random.random() < 0.08:
                name = pick(f"{name}.{domain}", f"{selector}.{domain}", f"{selector}._domainkey.{self.own}")
            self.maker.add(name, "TXT", record)
        return signature + message

    def change(self, message):
        head, separator, body = message.partition(b"\r\n\r\n")
        fate = self.random.random()
        if fate < 0.6:
            return message
        return self.pick(
            lambda: head + separator + body + b"-- \r\nlist footer\r\n",
            lambda: head + separator + body + b"\r\n\r\n",
            lambda: head + separator + body.replace(b"e", b"3", 1),
            lambda: head + separator + body.replace(b" ", b"  "),
            lambda: head.replace(b"Subject: ", b"Subject: [list] ") + separator + body,
            lambda: head.replace(b"Subject: ", b"subject:   ") + separator + body,
            lambda: head + b"\r\nTo: added@receiver.test" + separator + body,
            lambda: b"To: added@receiver.test\r\n" + head + separator + body,
            lambda: head + b"\r\nX-Added: 1" + separator + body,
            lambda: head.replace(b"b=", b"b=A", 1) + separator + body,
            lambda: head.replace(b"v=1;", b"v=1; x=1764583200;", 1) + separator + body,
            lambda: head.replace(b"rsa-sha256", b"rsa-sha1", 1) + separator + body,
        )()

    # ARC

    def forward(self, message):
        for hop in range(self.pick(1, 1, 2, 3)):
            _, private, public = self.maker.keys[self.pick(0, 1, 2)]
            domain = f"list{hop}.{self.provider}"
            selector = f"a{self.random.randrange(10**9)}"
            if self.random.random() < 0.93:
                self.maker.add(f"{selector}._domainkey.{domain}", "TXT", f"v=DKIM1; k=rsa; p={public}")
            results = f"Authentication-Results: {domain}; arc={'none' if hop == 0 else 'pass'}; spf=pass; dkim=fail"
            message = results.encode() + b"\r\n" + message
            fields = dkim.ARC(message).sign(
                selector.encode(), domain.encode(), private, domain.encode(),
                include_headers=[b"from", b"to", b"subject", b"date"],
            )
            message = b"".join(fields) + message.partition(b"\r\n")[2]
            if self.random.random() < 0.15:
                head, separator, body = message.partition(b"\r\n\r\n")
                message = self.pick(
                    lambda: head + separator + body + b"added\r\n",
                    lambda: head.replace(b"cv=pass", b"cv=none", 1) + separator + body,
                    lambda: head.replace(b"i=1", b"i=4", 1) + separator + body,
                    lambda: head.replace(b"cv=", b"cv=fail; y=", 1) + separator + body,
                )()
        return message


def pointer(address):
    if ":" in address:
        digits = "20010db8" + "0009" + "0" * 16 + "0009"
        return ".".join(reversed(digits)) + ".ip6.arpa"
    return ".".join(reversed(address.split("."))) + ".in-addr.arpa"
