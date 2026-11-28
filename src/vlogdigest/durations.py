# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Durations in the LogsQL style: ``30s``, ``15m``, ``24h``, ``7d``, ``1w``, ``1h30m``."""

from __future__ import annotations

import re

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_PART_RE = re.compile(r"(\d+)([smhdw])")


def parse_duration(text: str) -> int:
    """Return the duration in seconds."""
    s = text.strip()
    parts = _PART_RE.findall(s)
    if not parts or "".join(n + u for n, u in parts) != s:
        msg = f"invalid duration {text!r} (use e.g. 30m, 24h, 7d)"
        raise ValueError(msg)
    total = sum(int(n) * _UNITS[u] for n, u in parts)
    if total <= 0:
        msg = f"duration {text!r} must be positive"
        raise ValueError(msg)
    return total


def format_duration(seconds: int) -> str:
    """Format seconds in the largest unit that divides them exactly."""
    for unit in ("w", "d", "h", "m"):
        if seconds % _UNITS[unit] == 0:
            return f"{seconds // _UNITS[unit]}{unit}"
    return f"{seconds}s"
