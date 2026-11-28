# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Redaction before sending findings to an LLM."""

from vlogdigest.redact import Redactor


def test_stable_tokens_and_restore() -> None:
    """The same value gets the same placeholder, and restore reverses it."""
    r = Redactor()
    red = r.obj(
        {
            "a": "login from 192.0.2.7 by bob@example.com",
            "b": ["again 192.0.2.7", "198.51.100.1"],
        },
    )
    assert red == {
        "a": "login from <ip-1> by <email-1>",
        "b": ["again <ip-1>", "<ip-2>"],
    }
    assert r.restore("block <ip-1> and <ip-2>") == "block 192.0.2.7 and 198.51.100.1"


def test_ipv6_but_not_times() -> None:
    """IPv6 addresses are redacted, times are not."""
    r = Redactor()
    assert r.text("from 2001:db8:0:1::5 at 12:34:56") == "from <ip-1> at 12:34:56"
    assert r.text("to 2001:db8:85a3:0:0:8a2e:370:7334.") == "to <ip-2>."


def test_custom_patterns() -> None:
    """Extra regexes are redacted as secrets."""
    r = Redactor([r"\binternal\.example\b"])
    assert r.text("host a.internal.example") == "host a.<secret-1>"
