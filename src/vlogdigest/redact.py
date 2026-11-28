# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Replace IPs, e-mail addresses and custom patterns with stable placeholders.

Used before findings are sent to an LLM. The same value always gets the same
placeholder (``<ip-3>``), so the model can still correlate across findings,
and ``restore`` puts the real values back into the model's answer.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import JSON

_BUILTIN = [
    ("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("ip", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    # IPv6: the "::" abbreviated form, or at least four full groups (which
    # also covers MACs), so times like 12:34:56 stay readable.
    (
        "ip",
        (
            r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?"
            r"|\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b"
        ),
    ),
]


class Redactor:
    """Replaces sensitive values with placeholders, and back."""

    def __init__(self, extra_patterns: list[str] | None = None) -> None:
        """Use the built-in rules plus ``extra_patterns`` (regexes)."""
        rules = list(_BUILTIN) + [("secret", p) for p in extra_patterns or []]
        self.rules = [(name, re.compile(p)) for name, p in rules]
        self.forward: dict[str, str] = {}
        self.back: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def _token(self, kind: str, value: str) -> str:
        if value not in self.forward:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            tok = f"<{kind}-{self.counters[kind]}>"
            self.forward[value] = tok
            self.back[tok] = value
        return self.forward[value]

    def text(self, s: str) -> str:
        """Return ``s`` with every match replaced by its placeholder."""
        for kind, rx in self.rules:
            s = rx.sub(lambda m, k=kind: self._token(k, m.group(0)), s)
        return s

    def obj(self, o: JSON) -> JSON:
        """Redact every string in a JSON-like structure."""
        if isinstance(o, str):
            return self.text(o)
        if isinstance(o, dict):
            return {k: self.obj(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self.obj(v) for v in o]
        return o

    def restore(self, o: JSON) -> JSON:
        """Put the original values back in place of the placeholders."""
        if isinstance(o, str):
            if not self.back:
                return o
            rx = re.compile("|".join(re.escape(t) for t in self.back))
            return rx.sub(lambda m: self.back[m.group(0)], o)
        if isinstance(o, dict):
            return {k: self.restore(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self.restore(v) for v in o]
        return o
