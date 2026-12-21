#!/usr/bin/env python3
"""Writes tests/Paymastech.SkLogin.Tests/Fixtures/save_edge_packets.json.

The protocol vectors (test_vectors.json, section save) say what a packet must
look like. This list is about something else: places where the same rule
reads differently in Dart (the app), JavaScript (the Node library) and .NET
(this library). Whitespace classes, the end of the text in a regular
expression, case-insensitive matching, upper-casing, numbers and repeated
members in JSON.

`error` is what this library answers; no `error` means the packet is accepted.
`app` and `node` are set only where the app's parser (parseSkSavePacket) or
the Node library (checkSavePacket) answers differently: "accept" or a refusal
code. The rule the tests hold: wherever the answers differ, this library is
the one that refuses, so a packet the app would refuse never gets a sid.
packets.mjs checks the `node` answers; the `app` answers were taken by
running the list through the app's parser (secret_keeper aa5fd1b9).

    python3 tools/cross-check/make_edge_packets.py
"""
import json
import pathlib

SITE = "shop.example"
cases = []


def record(**over):
    base = {"type": "shop.example:x", "typeName": "T", "fields": [{"name": "N", "value": "V"}]}
    base.update(over)
    return base


def packet(*records, v=1):
    return json.dumps({"v": v, "records": list(records)}, ensure_ascii=False)


def add(note, text, error=None, site=None, app=None, node=None):
    case = {"note": note, "packet": text}
    if site:
        case["site"] = site
    if error:
        case["error"] = error
    if app is not None:
        case["app"] = app
    if node is not None:
        case["node"] = node
    cases.append(case)


def typed(kind, *fields):
    return record(type=kind, fields=[{"key": k, "name": k, "value": v} for k, v in fields])


def password(site_value):
    return packet(typed("login-password", ("password", "p"), ("site", site_value)))


def totp(**values):
    return packet(typed("totp", *({"secret": "JBSWY3DPEHPK3PXP", **values}).items()))


def links(items):
    return packet(typed("links", ("items", items)))


BAD, VERSION, FOREIGN, ACCEPT = "bad-packet", "bad-version", "foreign-site", "accept"

# The end of the text: $ of .NET also matches before a final line feed.
add("type with a line feed at the end", packet(record(type="abc\n")), BAD)
add("field key with a line feed at the end", packet(record(fields=[{"key": "a\n", "name": "N", "value": "V"}])), BAD)
add("password site with a line feed at the end", password("shop.example\n"), FOREIGN)
add("digits with a line feed at the end: the edges are cut first", totp(digits="6\n"))
add("link with a carriage return at the end of the line", links("- [a](https://a.example)\r\n- https://b.example\r"))

# Whitespace: the class of the rules has U+FEFF and lacks U+0085; \s of .NET is the other way round.
add("typeName of U+0085: not whitespace, the name is not empty", packet(record(typeName="\u0085")))
add("typeName of U+FEFF: whitespace, the name is empty", packet(record(typeName="\ufeff")), BAD)
add("typeName of U+180E: not whitespace", packet(record(typeName="\u180e")))
add("field name of U+200B: not whitespace", packet(record(fields=[{"name": "\u200b", "value": "V"}])))
add("typeName of every whitespace of the class: empty", packet(record(typeName="\t\n\v\f\r \u00a0\u1680\u2000\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")), BAD)
add("title within the limit only after the whitespace runs collapse", packet(record(title="a" * 50 + " \u3000 " * 30 + "b" * 49)))
add("password site with U+0085 in the path: not whitespace", password("shop.example/a\u0085b"))
add("password site with U+FEFF in the path: whitespace", password("shop.example/a\ufeffb"), FOREIGN)
add("password site with U+00A0 in the path: whitespace", password("shop.example/a\u00a0b"), FOREIGN)
add("secret with U+FEFF inside: whitespace is dropped", totp(secret="JBSW\ufeffY3DP"))
add("secret with U+0085 inside: not whitespace, not base32", totp(secret="JBSW\u0085Y3DP"), BAD)
add("digits with U+0085 at the edge: not cut", totp(digits="6\u0085"), BAD, app=ACCEPT)
add("digits with U+00A0 at the edges: cut", totp(digits="\u00a07\u00a0"))
add("period with U+FEFF at the edges: cut", totp(period="\ufeff60\ufeff"))
add("algorithm with U+0085 at the edge: not cut", totp(algorithm="SHA1\u0085"), BAD, app=ACCEPT)
add("algorithm of spaces only: the default", totp(algorithm=" "))
add("link line of U+0085 alone: not blank, not a link", links("https://a.example\n\u0085"), BAD)
add("link line of U+FEFF alone: blank", links("https://a.example\n\ufeff"))
add("link with U+00A0 after the marker", links("-\u00a0https://a.example"))

# Case: the rules know latin letters only.
add("password site in capitals", password("HTTPS://SHOP.EXAMPLE/Path"))
add("password site with the Kelvin sign for k", password("\u212a.shop.example"), FOREIGN)
add("password site of a sender with k, the Kelvin sign in its place", password("\u212aiosk.example"), FOREIGN, site="kiosk.example")
add("password site with the long s", password("\u017fhop.example"), FOREIGN)
add("password site with the dotless i", password("sh\u0131p.example"), FOREIGN, site="ship.example")
add("link scheme in capitals", links("* HTTPS://A.EXAMPLE"))
add("link scheme with the long s", links("- http\u017f://a.example"), BAD)
add("secret in lower case", totp(secret="jbsw y3dp-ehpk 3pxp=="))
add("secret with the dotless i", totp(secret="JBSW\u0131Y3D"), BAD, app=ACCEPT, node=ACCEPT)
add("secret with the long s", totp(secret="JB\u017fWY3DP"), BAD, app=ACCEPT, node=ACCEPT)
add("secret with the sharp s", totp(secret="JB\u00dfWY3DP"), BAD, node=ACCEPT)
add("secret with a ligature", totp(secret="JB\ufb01WY3DP"), BAD, node=ACCEPT)
add("algorithm in lower case with a hyphen", totp(algorithm=" sha-256 "))
add("algorithm with the long s", totp(algorithm="\u017fha1"), BAD, app=ACCEPT, node=ACCEPT)
add("type of a fullwidth letter", packet(record(type="\uff41")), BAD)

# Password site: the host is read by one expression everywhere.
add("password site with a query and no path", password("shop.example?x=1"))
add("password site with an empty fragment", password("shop.example#"))
add("password site with a port of six digits", password("shop.example:123456"), FOREIGN)
add("password site with an empty port", password("shop.example:"), FOREIGN)
add("password site with a dot at the end", password("shop.example."), FOREIGN)
add("password site with an empty label", password("a..shop.example"), FOREIGN)
add("password site with a hyphen at the end of a label", password("a-.shop.example"), FOREIGN)
add("password site with a space in the path", password("shop.example/a b"), FOREIGN)
add("sender with a path and capitals in the path", password("sub.shop.example"), site="shop.example/App")

# Numbers and parameters of a one-time code.
add("digits in fullwidth", totp(digits="\uff16"), BAD)
add("digits with a leading zero", totp(digits="06"), BAD)
add("period at the limit", totp(period=" 3600 "))
add("period over the limit", totp(period="3601"), BAD)
add("period with a leading zero", totp(period="030"), BAD)
add("period of five digits", totp(period="10000"), BAD)
add("secret of padding only", totp(secret="=="), BAD)
add("secret with a digit outside base32", totp(secret="JBSWY3DPEHPK3PX1"), BAD)

# Link lists.
add("link with spaces inside the brackets", links("- [a]( https://a.example )"))
add("link without a title", links("[](https://a.example)"))
add("link followed by text", links("- [a](https://a.example) more"), BAD)
add("link with a space in the address", links("- [a](https://a.example/x y)"), BAD)
add("marker without a space", links("-https://a.example"), BAD)
add("scheme without a host", links("- http://"), BAD)
add("scheme with a slash for a host", links("- http:///x"), BAD)
add("blank lines between links", links("\n- https://a.example\n\n   \n+ https://b.example\n"))

# JSON: what the reader accepts and how it compares.
body = '"records":' + json.dumps([record()])
add("v as 1.0", '{"v":1.0,' + body + "}")
add("v as 1e0", '{"v":1e0,' + body + "}")
add("v as 10e-1", '{"v":10e-1,' + body + "}")
add("v that rounds to 1", '{"v":1.00000000000000000001,' + body + "}")
add("v as a string", '{"v":"1",' + body + "}", VERSION)
add("v as true", '{"v":true,' + body + "}", VERSION)
add("v as null", '{"v":null,' + body + "}", VERSION)
add("v as 1.5", '{"v":1.5,' + body + "}", VERSION)
add("v too large for a number", '{"v":1e400,' + body + "}", VERSION)
add("v twice: the last one counts", '{"v":2,"v":1,' + body + "}")
add("v twice: the last one is from the future", '{"v":1,"v":2,' + body + "}", VERSION)
add("records twice: the last one counts", '{"v":1,"records":[],' + body + "}")
add("field value twice: the last one counts", '{"v":1,"records":[{"type":"a","typeName":"T","fields":[{"name":"N","value":"","value":"V"}]}]}')
add("whitespace around the packet", " \r\n\t{" + '"v":1,' + body + "}\n ")
add("byte order mark before the packet", "\ufeff{" + '"v":1,' + body + "}", BAD)
add("trailing comma", '{"v":1,' + body + ",}", BAD)
add("comment", '{"v":1,/* c */' + body + "}", BAD)
add("single quotes", "{'v':1," + body + "}", BAD)
add("text after the packet", '{"v":1,' + body + "} x", BAD)
add("a member the rules do not know, nested 200 deep", '{"v":1,"more":' + "[" * 200 + "]" * 200 + "," + body + "}")
add("a member the rules do not know, nested 5000 deep", '{"v":1,"more":' + "[" * 5000 + "]" * 5000 + "," + body + "}")
add("null for title, description, key and field type", packet(record(title=None, description=None, fields=[{"key": None, "name": "N", "value": "V", "type": None}])))
add("title as a number", packet(record(title=1)), BAD)
add("description as a number", packet(record(description=1)), BAD)
add("field as a list", packet(record(fields=[["N", "V"]])), BAD)
add("empty key", packet(record(fields=[{"key": "", "name": "N", "value": "V"}])), BAD)
add("value of 2000 characters outside the basic plane: 4000 units", packet(record(fields=[{"name": "N", "value": "\U0001f600" * 2000}])))
add("value of 2001 characters outside the basic plane", packet(record(fields=[{"name": "N", "value": "\U0001f600" * 2001}])), BAD)
add("half of a surrogate pair written as an escape", '{"v":1,"records":[{"type":"a","typeName":"T","fields":[{"name":"N","value":"\\ud83d"}]}]}', BAD, app=ACCEPT, node=ACCEPT)

out = pathlib.Path(__file__).resolve().parents[2] / "tests/Paymastech.SkLogin.Tests/Fixtures/save_edge_packets.json"
out.write_text(json.dumps({"site": SITE, "packets": cases}, ensure_ascii=True, indent=2) + "\n", encoding="ascii")
print(f"{len(cases)} packets -> {out}")
