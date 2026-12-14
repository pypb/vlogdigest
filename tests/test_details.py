# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Finding details (times, selector, link, example lines) and summary checks."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import FakeVL

from vlogdigest.checks import Runner, field_filter, parse_time
from vlogdigest.config import ConfigError
from vlogdigest.llm import build_input
from vlogdigest.report import Digest, render_html, render_markdown, render_short, to_json

if TYPE_CHECKING:
    from conftest import MakeConfig

    from vlogdigest.checks import CheckResult
    from vlogdigest.config import JSON, Config

UI = "https://logs.example.com/select/vmui"
END = datetime(2026, 3, 2, tzinfo=UTC)
# The made-up failed logins below come from two session units of one host.
STATS = [
    {
        "hostname": "web1",
        "unit": "session-12.scope",
        "src_ip": "192.0.2.7",
        "n": "4",
        "first": "2026-03-01T08:00:00.123456789Z",
        "last": "2026-03-01T09:00:00Z",
    },
    {
        "hostname": "web1",
        "unit": "session-345.scope",
        "src_ip": "192.0.2.7",
        "n": "2",
        "first": "2026-03-01T07:30:00Z",
        "last": "2026-03-01T10:15:00.5Z",
    },
]
LATEST = [
    {"_time": "2026-03-01T10:15:00.5Z", "_msg": "Failed password for root from 192.0.2.7\n"},
    {"_time": "2026-03-01T09:00:00Z", "_msg": "Failed password for admin from 192.0.2.7"},
]
EARLIEST = [{"_time": "2026-03-01T07:30:00Z", "_msg": "Invalid user test from 192.0.2.7"}]


def config(make_config: MakeConfig, check: dict[str, JSON], **extra: JSON) -> Config:
    """Return a config with one check, a 1d window ending at END and a UI URL."""
    extra = {"window": "1d", "baseline": {"periods": 2}, "timezone": "UTC", **extra}
    return make_config([check], victorialogs={"url": "http://vl:9428", "ui_url": UI + "/"}, **extra)


def run(cfg: Config, table: list[tuple[str, list[dict[str, Any]]]]) -> tuple[CheckResult, FakeVL]:
    """Run the only check with the window ending at END."""
    vl = FakeVL(table)
    return Runner(cfg, vl, END).run(cfg.checks[0]), vl


def threshold_check(**kw: JSON) -> dict[str, JSON]:
    """Return a failed-login threshold check grouped by host, unit and source."""
    return {
        "name": "auth",
        "type": "threshold",
        "filter": '"Failed password" or "Invalid user"',
        "pipes": '| extract "from <src_ip> "',
        "by": ["hostname", "unit", "src_ip"],
        "normalize_fields": ["unit"],
        "threshold": 3,
        **kw,
    }


def test_threshold_details(make_config: MakeConfig) -> None:
    """A finding gets its first and last time, selector, link and examples."""
    cfg = config(make_config, threshold_check(samples=3))
    res, vl = run(
        cfg,
        [
            (r"sort by \(_time desc\)", [*LATEST, {"_time": "x", "_msg": "dropped"}]),
            (r"sort by \(_time\) ", EARLIEST),
            (r"min\(_time\) first", STATS),
        ],
    )
    assert res.error is None
    assert res.warnings == []
    (f,) = res.findings
    assert f.current == 6
    assert f.key == {"hostname": "web1", "unit": "session-<N>.scope", "src_ip": "192.0.2.7"}
    assert f.first == datetime(2026, 3, 1, 7, 30, tzinfo=UTC)
    assert f.last == datetime(2026, 3, 1, 10, 15, 0, 500000, tzinfo=UTC)
    # Both raw units behind the normalized one are selected.
    assert f.selector == (
        '("Failed password" or "Invalid user") | extract "from <src_ip> "'
        ' | filter hostname:="web1" unit:in("session-12.scope", "session-345.scope")'
        ' src_ip:="192.0.2.7"'
    )
    # Two latest lines and the earliest, oldest first, trailing newline gone.
    assert [s["_msg"] for s in f.samples] == [
        "Invalid user test from 192.0.2.7",
        "Failed password for admin from 192.0.2.7",
        "Failed password for root from 192.0.2.7",
    ]
    assert any(q.endswith("| fields _time, _msg") for q in vl.queries)

    url = urlsplit(f.link)
    assert f"{url.scheme}://{url.netloc}{url.path}" == UI + "/"
    assert url.fragment.startswith("/?")
    params = parse_qs(url.fragment[2:])
    assert params == {
        "query": [f.selector],
        "g0.range_input": ["1d"],
        "g0.end_input": ["2026-03-02T00:00:00Z"],
        "g0.relative_time": ["none"],
    }
    assert "+" not in url.fragment  # spaces are %20


def test_few_lines_need_no_earliest_query(make_config: MakeConfig) -> None:
    """When all lines fit in the samples, one query fetches them."""
    cfg = config(make_config, threshold_check(threshold=1))
    stats = [{**STATS[0], "n": "2"}]
    res, vl = run(cfg, [(r"sort by \(_time desc\)", LATEST), (r"min\(_time\) first", stats)])
    assert len(res.findings[0].samples) == 2
    assert not any(r"sort by (_time) " in q for q in vl.queries)


def test_no_ui_url_no_link_and_samples_off(make_config: MakeConfig) -> None:
    """Without ui_url there is no link; samples: 0 fetches no lines."""
    cfg = make_config([threshold_check(samples=0)], window="1d", baseline={"periods": 2})
    res, vl = run(cfg, [(r"min\(_time\) first", STATS)])
    (f,) = res.findings
    assert f.link == ""
    assert f.selector
    assert f.samples == []
    assert not any("sort by (_time" in q for q in vl.queries)


def test_sample_failure_is_a_warning(make_config: MakeConfig) -> None:
    """A failing example query leaves the finding and adds one warning."""

    class Failing(FakeVL):
        def query(self, q: str) -> list[dict[str, Any]]:
            if "sort by (_time" in q:
                msg = "boom"
                raise RuntimeError(msg)
            return super().query(q)

    cfg = config(make_config, threshold_check())
    vl = Failing([(r"min\(_time\) first", STATS)])
    res = Runner(cfg, vl, END).run(cfg.checks[0])
    assert res.error is None
    assert len(res.findings) == 1
    assert res.warnings == ["cannot fetch example lines: RuntimeError"]


def test_patterns_selector_matches_the_pattern(make_config: MakeConfig) -> None:
    """A pattern finding selects its lines by the collapsed message."""
    check: dict[str, JSON] = {"name": "err", "type": "patterns", "by": ["hostname"]}
    cfg = config(make_config, check)
    stats = [
        {"hostname": "db1", "_msg": "disk <N> failed", "n": "3", "first": "", "last": ""},
    ]
    res, _ = run(cfg, [(r"min\(_time\) first", stats)])
    (f,) = res.findings
    assert f.kind == "new_pattern"
    assert f.selector == (
        "(*) | copy _msg as pattern | collapse_nums at pattern"
        ' | filter hostname:="db1" pattern:="disk <N> failed"'
    )
    assert f.first is None


def test_volume_link_covers_the_period_before(make_config: MakeConfig) -> None:
    """A volume finding links to its window and the baseline period before it."""
    check: dict[str, JSON] = {"name": "vol", "type": "volume", "by": ["hostname"]}
    cfg = config(make_config, check, baseline={"periods": 1})
    res, vl = run(cfg, [(r"\[2026-02-28T", [{"hostname": "gone", "n": "500"}])])
    (f,) = res.findings
    assert f.kind == "silent"
    assert f.selector == '(*) | filter hostname:="gone"'
    assert parse_qs(urlsplit(f.link).fragment[2:])["g0.range_input"] == ["2d"]
    assert f.samples == []  # volume checks fetch no lines by default
    assert len(vl.queries) == 2


def summary_check(**kw: JSON) -> dict[str, JSON]:
    """Return a login summary per user and source."""
    return {
        "name": "logins",
        "type": "summary",
        "filter": '"Accepted publickey"',
        "by": ["user", "src_ip"],
        "ignore": ["^user=deploy "],
        **kw,
    }


LOGINS = [
    {"user": "alice", "src_ip": "192.0.2.1", "n": "5", "first": "2026-03-01T06:00:00Z"},
    {"user": "bob", "src_ip": "198.51.100.9", "n": "1", "last": "2026-03-01T23:59:00Z"},
    {"user": "deploy", "src_ip": "192.0.2.50", "n": "300"},
]


def test_summary_rows(make_config: MakeConfig) -> None:
    """A summary lists rows, new ones first, and flags nothing."""
    cfg = config(make_config, summary_check())
    baseline = [{"user": "alice", "src_ip": "192.0.2.1", "n": "20"}]
    res, vl = run(cfg, [(r"min\(_time\) first", LOGINS), (r"\[2026-02-27T", baseline)])
    assert res.findings == []
    assert [(r.key["user"], r.is_new) for r in res.rows] == [("bob", True), ("alice", False)]
    assert all(r.link and r.selector for r in res.rows)
    assert not any("sort by (_time" in q for q in vl.queries)  # no samples by default

    digest = Digest(cfg, [res], END, window_end=END)
    assert digest.quiet
    assert digest.quiet_checks == []
    md = render_markdown(digest)
    assert "| user | src_ip | count | usually | when |  |" in md
    assert "| bob | 198.51.100.9 | 1 | – | 23:59 | **new** [logs](" in md
    assert "| alice | 192.0.2.1 | 5 | 10 | 06:00 | [logs](" in md
    assert "deploy" not in md
    # New rows go out even when the digest is otherwise quiet.
    short = render_short(digest)
    assert short.startswith("All 0 checks quiet")
    assert "**logins**: 1 new\n- `user=bob src_ip=198.51.100.9`: 1" in short
    html = render_html(digest)
    # A list, not a table: a wide table shrinks the whole mail on a phone.
    assert "<table" not in html
    assert "<b>bob</b> · 198.51.100.9" in html
    assert "×5 (usually 10)" in html
    assert ">new</span>" in html
    assert 'href="#check-logins"' in html
    assert to_json(digest)["checks"][0]["rows"][0]["key"]["user"] == "bob"
    data = build_input(cfg, [res])
    assert data["summaries"][0]["rows"][0] == {
        "key": {"user": "bob", "src_ip": "198.51.100.9"},
        "count": 1,
        "new": True,
    }
    assert data["summaries"][0]["rows"][1] == {
        "key": {"user": "alice", "src_ip": "192.0.2.1"},
        "count": 5,
        "usual": round(res.rows[1].baseline_mean or 0, 1),
    }
    assert "count_is" not in data["summaries"][0]
    assert data["checks_without_findings"] == []


def test_empty_summary(make_config: MakeConfig) -> None:
    """A summary without lines says so instead of showing an empty table."""
    cfg = config(make_config, summary_check())
    res, _ = run(cfg, [])
    digest = Digest(cfg, [res], END, window_end=END)
    assert "## logins\n\nNone in the window." in render_markdown(digest)
    assert render_short(digest) == "All 0 checks quiet (2026-03-01 00:00 to 2026-03-02 00:00 UTC)."


def test_report_shows_details(make_config: MakeConfig) -> None:
    """Markdown and HTML show the times, the link and the example lines."""
    cfg = config(make_config, threshold_check(), timezone="Europe/Stockholm")
    res, _ = run(
        cfg,
        [
            (r"sort by \(_time desc\)", LATEST),
            (r"sort by \(_time\) ", EARLIEST),
            (r"min\(_time\) first", STATS),
        ],
    )
    res.findings[0].samples.append({"_time": "2026-03-01T11:00:00Z", "_msg": "<script>"})
    digest = Digest(cfg, [res], END, window_end=END)
    md = render_markdown(digest)
    # Times are local (CET is UTC+1), without the date in a one-day window.
    assert "`: 6 (usually 0) · 08:30–11:15 · [logs](https://logs.example.com/" in md
    assert "  08:30:00  Invalid user test from 192.0.2.7" in md
    html = render_html(digest)
    assert "logs ↗</a>" in html
    assert "&lt;script&gt;" in html
    assert "<script>" not in html
    data = build_input(cfg, [res])
    f = data["checks"][0]["findings"][0]
    assert "link" not in f
    assert len(f["samples"]) == 2
    assert f["first"] == "2026-03-01T07:30:00+00:00"


def test_dates_shown_when_window_is_relative(make_config: MakeConfig) -> None:
    """A window that ends now can span two dates: times get their date."""
    cfg = make_config([{"name": "a", "type": "volume"}], timezone="UTC")
    digest = Digest(cfg, [], END)
    assert digest.when("2026-03-01T07:30:00Z") == "03-01 07:30:00"
    assert digest.when("not a time") == ""


@pytest.mark.parametrize(
    ("name", "values", "expected"),
    [
        ("unit", {"a"}, 'unit:="a"'),
        ("unit", {""}, 'unit:=""'),
        ("user.username", {'say "hi"'}, '"user.username":="say \\"hi\\""'),
        ("host", {"b", "a"}, 'host:in("a", "b")'),
        ("_msg", {"ünï"}, '_msg:="ünï"'),
    ],
)
def test_field_filter(name: str, values: set[str], expected: str) -> None:
    """Values are quoted, names when needed; several values become in()."""
    assert field_filter(name, values) == expected


def test_parse_time() -> None:
    """Nanoseconds are cut to microseconds; junk is None."""
    assert parse_time("2026-03-01T07:30:00.123456789Z") == datetime(
        2026, 3, 1, 7, 30, 0, 123456, tzinfo=UTC
    )
    assert parse_time("") is None


@pytest.mark.parametrize(
    ("check", "msg"),
    [
        ({"samples": -1}, "samples"),
        ({"samples": 21}, "samples"),
        ({"samples": True}, "samples"),
    ],
)
def test_bad_samples(make_config: MakeConfig, check: dict[str, JSON], msg: str) -> None:
    """Samples must be a small whole number."""
    with pytest.raises(ConfigError, match=msg):
        make_config([{"name": "a", "type": "threshold", **check}])


def test_sample_defaults_and_ui_url(make_config: MakeConfig) -> None:
    """Threshold and patterns checks show 2 lines by default, others none."""
    cfg = make_config(
        [{"name": t, "type": t} for t in ("volume", "threshold", "patterns", "summary")],
    )
    assert [c.sample_count for c in cfg.checks] == [0, 2, 2, 0]
    with pytest.raises(ConfigError, match="ui_url"):
        make_config([], victorialogs={"url": "http://vl", "ui_url": "logs.example.com"})
