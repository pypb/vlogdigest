# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""The volume, threshold and patterns checks against a fake VictoriaLogs."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from conftest import FakeVL

from vlogdigest.checks import CheckResult, Runner
from vlogdigest.llm import build_input

if TYPE_CHECKING:
    from conftest import MakeConfig

    from vlogdigest.config import JSON, Config

NO_OFFSET = r"^_time:1d \("

type Table = list[tuple[str, list[dict[str, Any]]]]


def day(k: int) -> str:
    """Match the volume query for the baseline period ``k`` days back."""
    return rf"^_time:1d offset {k}d "


def rows(**counts: int) -> list[dict[str, Any]]:
    """Return stats rows with one count per host."""
    return [{"hostname": h, "n": str(n)} for h, n in counts.items()]


def volume_check(**kw: JSON) -> dict[str, JSON]:
    """Return a volume check by hostname with a low min_count."""
    return {"name": "vol", "type": "volume", "by": ["hostname"], "min_count": 10, **kw}


def run(cfg: Config, table: Table) -> tuple[CheckResult, FakeVL]:
    """Run the first check against a fake that answers from ``table``."""
    vl = FakeVL(table)
    return Runner(cfg, vl).run(cfg.checks[0]), vl


def test_volume_kinds(make_config: MakeConfig) -> None:
    """Spikes, drops, silent and new groups are found and ordered."""
    cfg = make_config([volume_check(silent_min=5)], baseline={"periods": 3})
    base = rows(steady=100, spiky=100, droppy=100, gone=50)
    table = [(NO_OFFSET, rows(steady=110, spiky=900, droppy=5, fresh=40))]
    table += [(day(k), base) for k in (1, 2, 3)]
    res, vl = run(cfg, table)
    assert res.error is None
    assert len(vl.queries) == 4
    kinds = {f.key["hostname"]: f.kind for f in res.findings}
    assert kinds == {"spiky": "spike", "droppy": "drop", "gone": "silent", "fresh": "new_group"}
    # silent first, then new, then spikes and drops
    assert [f.kind for f in res.findings] == ["silent", "new_group", "spike", "drop"]


def test_volume_noisy_baseline_needs_zscore(make_config: MakeConfig) -> None:
    """3x the mean is not a spike when the baseline varies that much anyway."""
    cfg = make_config([volume_check()], baseline={"periods": 4})
    table = [(NO_OFFSET, rows(h=300))]
    table += [(day(k), rows(h=n)) for k, n in zip((1, 2, 3, 4), (10, 400, 10, 0), strict=True)]
    res, _ = run(cfg, table)
    assert res.findings == []


def test_volume_min_count_and_silent_min(make_config: MakeConfig) -> None:
    """Small groups are ignored, and so is silence of rarely logging ones."""
    cfg = make_config([volume_check(min_count=100, silent_min=20)], baseline={"periods": 1})
    table = [(NO_OFFSET, rows(small=50)), (day(1), rows(small=5, rare=10))]
    res, _ = run(cfg, table)
    assert res.findings == []


def test_ignore_and_normalize_fields(make_config: MakeConfig) -> None:
    """Normalized fields merge groups; ignored groups are dropped."""
    check: dict[str, JSON] = {
        "name": "vol",
        "type": "volume",
        "by": ["hostname", "unit"],
        "normalize_fields": ["unit"],
        "ignore": ["unit=cron"],
        "min_count": 1,
    }
    cfg = make_config([check], baseline={"periods": 1})
    now = [
        {"hostname": "h1", "unit": "session-12.scope", "n": "60"},
        {"hostname": "h1", "unit": "session-345.scope", "n": "60"},
        {"hostname": "h1", "unit": "cron.service", "n": "999"},
    ]
    before = [{"hostname": "h1", "unit": "session-4242.scope", "n": "10"}]
    res, _ = run(cfg, [(NO_OFFSET, now), (day(1), before)])
    [f] = res.findings
    assert f.key == {"hostname": "h1", "unit": "session-<N>.scope"}
    assert f.current == 120
    assert f.kind == "spike"


def test_threshold(make_config: MakeConfig) -> None:
    """Groups at or above the threshold are reported with their baseline."""
    cfg = make_config(
        [{"name": "auth", "type": "threshold", "by": ["hostname"], "threshold": 5}],
        baseline={"periods": 7},
    )
    table = [(NO_OFFSET, rows(a=4, b=12, c=50)), (r"^_time:1w offset 1d ", rows(b=14))]
    res, vl = run(cfg, table)
    assert [(f.key["hostname"], f.current) for f in res.findings] == [("c", 50), ("b", 12)]
    assert res.findings[1].baseline_mean == 2.0
    assert "| sort by (n desc) | limit 20000" in vl.queries[1]


def test_threshold_no_hits_skips_baseline(make_config: MakeConfig) -> None:
    """Without hits, the baseline is not queried."""
    cfg = make_config([{"name": "auth", "type": "threshold", "threshold": 5}])
    res, vl = run(cfg, [(NO_OFFSET, [{"n": "1"}])])
    assert res.findings == []
    assert len(vl.queries) == 1


def test_patterns(make_config: MakeConfig) -> None:
    """New patterns and spiking patterns are reported, steady ones not."""
    check: dict[str, JSON] = {
        "name": "err",
        "type": "patterns",
        "by": ["hostname"],
        "min_count": 5,
        "spike_ratio": 5,
        "ignore": ["noise"],
    }
    cfg = make_config([check], baseline={"periods": 2})
    now = [
        {"hostname": "a", "_msg": "disk sdb failed", "n": "3"},
        {"hostname": "a", "_msg": "timeout after <N>ms", "n": "40"},
        {"hostname": "a", "_msg": "steady error", "n": "6"},
        {"hostname": "a", "_msg": "noise", "n": "100"},
    ]
    base = [
        {"hostname": "a", "_msg": "timeout after <N>ms", "n": "8"},
        {"hostname": "a", "_msg": "steady error", "n": "10"},
    ]
    res, vl = run(cfg, [(NO_OFFSET, now), (r"^_time:2d offset 1d ", base)])
    assert [(f.kind, f.message) for f in res.findings] == [
        ("new_pattern", "disk sdb failed"),
        ("pattern_spike", "timeout after <N>ms"),
    ]
    assert "| collapse_nums | stats by (hostname, _msg)" in vl.queries[0]


def test_error_is_captured(make_config: MakeConfig) -> None:
    """A failing query ends up in the result instead of being raised."""

    class Broken:
        def query(self, _q: str) -> list[dict[str, Any]]:
            msg = "down"
            raise RuntimeError(msg)

    cfg = make_config([volume_check()])
    res = Runner(cfg, Broken()).run(cfg.checks[0])
    assert res.error == "RuntimeError: down"
    assert res.findings == []


def test_threshold_value(make_config: MakeConfig) -> None:
    """A threshold on a stats function; its baseline is the mean per period."""
    cfg = make_config(
        [
            {
                "name": "scans",
                "type": "threshold",
                "by": ["hostname"],
                "value": "count_uniq(dst_port)",
                "threshold": 100,
            },
        ],
        baseline={"periods": 3},
    )
    table = [(NO_OFFSET, rows(a=20, b=600))]
    table += [(day(k), rows(b=30)) for k in (1, 2)]
    res, vl = run(cfg, table)
    assert [(f.key["hostname"], f.current) for f in res.findings] == [("b", 600)]
    assert res.findings[0].baseline_mean == 20.0
    stats = [q for q in vl.queries if "| stats " in q]
    assert all("count_uniq(dst_port) n" in q for q in stats)
    # The window, then one query per baseline period, none over the whole span.
    assert [q.split(" (")[0] for q in stats] == [
        "_time:1d",
        "_time:1d offset 1d",
        "_time:1d offset 2d",
        "_time:1d offset 3d",
    ]
    assert build_input(cfg, [res])["checks"][0]["count_is"] == "count_uniq(dst_port)"
