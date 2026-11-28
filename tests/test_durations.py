# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Parsing and formatting LogsQL durations."""

import pytest

from vlogdigest.durations import format_duration, parse_duration


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("30s", 30), ("15m", 900), ("24h", 86400), ("7d", 604800), ("1w", 604800), ("1h30m", 5400)],
)
def test_parse(text: str, seconds: int) -> None:
    """Single and combined units are parsed."""
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "1", "1x", "h", "1h 30m", "0h"])
def test_parse_invalid(text: str) -> None:
    """Malformed and zero durations are rejected."""
    with pytest.raises(ValueError, match="duration"):
        parse_duration(text)


@pytest.mark.parametrize(
    ("seconds", "text"),
    [(86400, "1d"), (604800, "1w"), (5400, "90m"), (90, "90s"), (172800, "2d")],
)
def test_format(seconds: int, text: str) -> None:
    """Durations are formatted in the largest exact unit."""
    assert format_duration(seconds) == text
