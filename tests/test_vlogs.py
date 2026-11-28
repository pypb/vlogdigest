# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Building LogsQL queries."""

from vlogdigest.vlogs import stats_query, time_filter


def test_time_filter() -> None:
    """Windows and offsets are written in the largest exact unit."""
    assert time_filter(86400) == "_time:1d"
    assert time_filter(86400, 172800) == "_time:1d offset 2d"


def test_stats_query() -> None:
    """Filter, pipes, grouping and limit end up in the right order."""
    q = stats_query(
        time_filter(86400),
        "a or b",
        by=["hostname", "unit"],
        pipes="| extract x",
        limit=100,
    )
    assert q == (
        "_time:1d (a or b) | extract x | stats by (hostname, unit) count() n"
        " | sort by (n desc) | limit 100"
    )
    assert stats_query(time_filter(3600), "", by=[]) == "_time:1h (*) | stats count() n"
