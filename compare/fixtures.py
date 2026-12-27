"""Writes the signed messages that the tests start from. The private keys are not kept."""

import pathlib
import sys

import dkim

from cases import edwards_key, rsa_key

HEAD = """\
From: "Shop" <orders@shop.example>
To: You <you@receiver.example>
Subject: Your order
Date: Mon, 01 Dec 2025 10:00:00 +0000
Message-ID: <1@shop.example>

Hello,

your order is on its way.
"""
FIELDS = [b"from", b"to", b"subject", b"date", b"message-id"]


def received(sender, client, host, by):
    return (
        f"Return-Path: <{sender}>\n"
        f"Received: from {host} ({host} [{client}])\n"
        f"\tby {by} (Postfix) with ESMTPS id 4Xyz\n"
        f"\tfor <you@receiver.example>; Mon, 01 Dec 2025 10:00:05 +0000\n"
    )


def sign(message, key, selector, domain, forms):
    algorithm, private, _ = key
    signer = dkim.DKIM(message, signature_algorithm=algorithm)
    return signer.sign(selector, domain, private, canonicalize=forms, include_headers=FIELDS) + message


def record(name, key):
    kind = key[0].partition(b"-")[0].decode()
    return f"{name} TXT v=DKIM1; k={kind}; p={key[2]}\n"


def main():
    target = pathlib.Path(sys.argv[1])
    message = HEAD.replace("\n", "\r\n").encode()
    own, provider, sealer, edwards = rsa_key(2048), rsa_key(2048), rsa_key(2048), edwards_key()
    simple, relaxed = (b"simple", b"simple"), (b"relaxed", b"relaxed")
    outside = received("bounce@shop.example", "192.0.2.10", "mail.shop.example", "mx.receiver.example")

    def write(name, head, body):
        (target / name).write_bytes(head.encode() + body.replace(b"\r\n", b"\n"))

    write("own.eml", outside, sign(message, own, b"s1", b"shop.example", relaxed))
    write("simple.eml", outside, sign(message, own, b"s1", b"shop.example", simple))
    write("edwards.eml", outside, sign(message, edwards, b"e1", b"shop.example", relaxed))
    by_provider = received("b.42@bounce.provider.example", "198.51.100.20", "out.provider.example", "mx.receiver.example")
    write("provider.eml", by_provider, sign(message, provider, b"p1", b"provider.example", relaxed))
    write("unsigned.eml", outside, message)

    listed = sign(message, own, b"s1", b"shop.example", relaxed)
    for hop in (b"list.example", b"second.example"):
        chain = b"none" if hop == b"list.example" else b"pass"
        results = b"Authentication-Results: " + hop + b"; arc=" + chain + b"; spf=pass; dkim=pass; dmarc=pass\r\n"
        sealed = dkim.ARC(results + listed).sign(b"a1", hop, sealer[1], hop, include_headers=FIELDS)
        listed = b"".join(sealed) + listed
    by_list = received("news-bounces@list.example", "203.0.113.5", "mail.list.example", "mx.receiver.example")
    write("sealed.eml", by_list, listed)

    (target / "names.dns").write_text(
        "# Everything that is not here does not exist.\n* !nxdomain\n"
        "shop.example TXT v=spf1 ip4:192.0.2.10 -all\nshop.example A 192.0.2.80\n"
        "_dmarc.shop.example TXT v=DMARC1; p=reject; rua=mailto:reports@shop.example\n"
        + record("s1._domainkey.shop.example", own)
        + record("e1._domainkey.shop.example", edwards)
        + "10.2.0.192.in-addr.arpa PTR mail.shop.example.\nmail.shop.example A 192.0.2.10\n"
        "bounce.provider.example TXT v=spf1 ip4:198.51.100.0/24 -all\n"
        + record("p1._domainkey.provider.example", provider)
        + "20.100.51.198.in-addr.arpa PTR out.provider.example.\nout.provider.example A 198.51.100.20\n"
        "list.example TXT v=spf1 ip4:203.0.113.5 -all\n"
        + record("a1._domainkey.list.example", sealer)
        + record("a1._domainkey.second.example", sealer)
        + "5.113.0.203.in-addr.arpa PTR mail.list.example.\nmail.list.example A 203.0.113.5\n"
    )


if __name__ == "__main__":
    main()
