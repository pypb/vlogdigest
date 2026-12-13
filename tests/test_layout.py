# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""How the report is laid out: order, grouping and which example lines show."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from vlogdigest.checks import CheckResult, Finding
from vlogdigest.report import Digest, by_key, render_html, render_markdown, shown_samples

if TYPE_CHECKING:
    from conftest import MakeConfig

END = datetime(2026, 3, 2, tzinfo=UTC)


def sample(t: str, msg: str) -> dict[str, str]:
    """Return an example line logged at 2026-03-01 ``t`` UTC."""
    return {"_time": f"2026-03-01T{t}Z", "_msg": msg}


def test_threshold_samples_drop_repeats_and_colours() -> None:
    """Lines that say the same thing show once, without terminal colours."""
    f = Finding(
        "over_threshold",
        {"host": "web1"},
        3,
        samples=[
            sample("01:00:00", "\x1b[31mdisk full\x1b[0m"),
            sample("02:00:00", "disk  full"),
            sample("03:00:00", "disk gone"),
        ],
    )
    assert [s["_msg"] for s in shown_samples(f)] == ["disk full", "disk gone"]


def test_pattern_shows_only_its_latest_line() -> None:
    """A pattern's latest line stands in for the pattern and its other lines."""
    f = Finding(
        "new_pattern",
        {"host": "web1"},
        9,
        message="job <N> failed",
        samples=[sample("01:00:00", "job 1 failed"), sample("09:00:00", "job 9 failed")],
    )
    assert shown_samples(f) == [sample("09:00:00", "job 9 failed")]


def test_layout(make_config: MakeConfig) -> None:
    """Critical checks come first, and findings with one key share one item."""
    cfg = make_config(
        [
            {"name": "patterns", "type": "patterns", "severity": "warning"},
            {"name": "logins", "type": "threshold", "severity": "critical"},
        ],
        window="1d",
        timezone="UTC",
    )
    web1 = {"host": "web1"}
    patterns = CheckResult(
        cfg.checks[0],
        findings=[
            Finding(
                "new_pattern", web1, 1, 0, message="a <N>", samples=[sample("01:00:00", "a 1")]
            ),
            Finding("new_pattern", {"host": "db1"}, 1, 0, message="c"),
            Finding(
                "new_pattern", web1, 1, 0, message="b <N>", samples=[sample("02:00:00", "b 2")]
            ),
        ],
    )
    logins = CheckResult(cfg.checks[1], findings=[Finding("over_threshold", web1, 5, 0)])
    digest = Digest(cfg, [patterns, logins], END, window_end=END)

    assert [r.check.name for r in digest.reported] == ["logins", "patterns"]
    groups = by_key(patterns.findings)
    assert [[f.message for f in g] for g in groups] == [["a <N>", "b <N>"], ["c"]]

    html = render_html(digest)
    assert html.index('id="check-logins"') < html.index('id="check-patterns"')
    assert html.count("web1</b>") == 2  # once for logins, once for both patterns
    assert "a 1" in html
    assert "a &lt;N&gt;" not in html  # the real line replaces the pattern
    assert ">c</div>" in html  # no example line: the pattern shows
    md = render_markdown(digest)
    assert md.index("## logins") < md.index("## patterns")
    assert "01:00:00  a 1" in md
