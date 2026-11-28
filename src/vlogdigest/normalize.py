# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Turn log lines and field values into stable patterns.

VictoriaLogs' ``collapse_nums`` pipe already replaces decimal numbers with
``<N>``. This goes further so that values differing only by an id end up as
the same pattern: hex ids (``vethc0a7553``), UUIDs and ANSI colour codes.
"""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# Hex runs of 6+ characters that contain a digit (so "deadbeef"-like words
# that happen to be hex survive, but ids like c0a7553 do not).
_HEX_RE = re.compile(r"(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{6,}")
_NUM_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")

MAX_PATTERN_LEN = 300


def normalize(text: str, max_len: int = MAX_PATTERN_LEN) -> str:
    """Return ``text`` with ids, numbers, colours and extra whitespace collapsed."""
    s = _ANSI_RE.sub("", text)
    s = _UUID_RE.sub("<N>", s)
    s = _HEX_RE.sub("<N>", s)
    s = _NUM_RE.sub("<N>", s)
    s = _WS_RE.sub(" ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s
