# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Turn log lines and field values into stable patterns.

VictoriaLogs' ``collapse_nums`` pipe already replaces decimal numbers with
``<N>``. This goes further so that values differing only by an id end up as
the same pattern: hex ids (``vethc0a7553``), UUIDs, ANSI colour codes,
other control characters and leading timestamps.
"""

from __future__ import annotations

import re

# collapse_nums has usually turned "\x1b[0;31m" into "\x1b[<N>m" by now.
# Some loggers' escapes lose the ESC on the way, so a bare colour code
# ("[<N>m", "[0;31m") goes too.
_ANSI_RE = re.compile(
    r"\x1b\[(?:[0-9;]|<N>)*[A-Za-z]|\[(?:\d+|<N>)(?:;(?:\d+|<N>))*m",
)
# What is left of C0 and C1 control characters (tabs and newlines are
# whitespace and handled below).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# Hex runs of 6+ characters that contain a digit (so "deadbeef"-like words
# that happen to be hex survive, but ids like c0a7553 do not).
_HEX_RE = re.compile(r"(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{6,}")
_NUM_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")
# A date and time at the start, once numbers are <N>: "<N>-<N>-<N> <N>:<N>:<N>",
# "[<N>-<N>-<N>T<N>:<N>:<N>.<N>+<N>:<N>]", "<N>/<N>/<N> <N>:<N>:<N>".
_LEADING_TS_RE = re.compile(
    r"^\[?<N>[-/.]<N>[-/.]<N>[ T]<N>:<N>(?::<N>)?(?:[.,]<N>)?(?:Z|[+-]<N>(?::?<N>)?)?\]?\s*",
)

MAX_PATTERN_LEN = 300


def normalize(text: str, max_len: int = MAX_PATTERN_LEN) -> str:
    """Return ``text`` with ids, numbers, colours, timestamps and extra whitespace collapsed."""
    s = _ANSI_RE.sub("", text)
    s = _CTRL_RE.sub(" ", s)
    s = _UUID_RE.sub("<N>", s)
    s = _HEX_RE.sub("<N>", s)
    s = _NUM_RE.sub("<N>", s)
    s = _WS_RE.sub(" ", s).strip()
    s = _LEADING_TS_RE.sub("", s)
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return s
