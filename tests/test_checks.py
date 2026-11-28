from conftest import FakeVL

from vlogdigest.checks import Runner

NO_OFFSET = r"^_time:1d \("


def day(k):
    return rf"^_time:1d offset {k}d "


def rows(**counts):
    return [{"hostname": h, "n": str(n)} for h, n in counts.items()]


def volume_check(**kw):
    return {"name": "vol", "type": "volume", "by": ["hostname"], "min_count": 10, **kw}


def run(cfg, table):
    vl = FakeVL(table)
    return Runner(cfg, vl).run(cfg.checks[0]), vl


def test_volume_kinds(make_config):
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


def test_volume_noisy_baseline_needs_zscore(make_config):
    cfg = make_config([volume_check()], baseline={"periods": 4})
    table = [(NO_OFFSET, rows(h=300))]
    table += [(day(k), rows(h=n)) for k, n in zip((1, 2, 3, 4), (10, 400, 10, 0), strict=True)]
    res, _ = run(cfg, table)
    assert res.findings == []  # 3.0x the mean, but well within its spread


def test_volume_min_count_and_silent_min(make_config):
    cfg = make_config([volume_check(min_count=100, silent_min=20)], baseline={"periods": 1})
    table = [(NO_OFFSET, rows(small=50)), (day(1), rows(small=5, rare=10))]
    res, _ = run(cfg, table)
    assert res.findings == []


def test_ignore_and_normalize_fields(make_config):
    check = {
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
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.key == {"hostname": "h1", "unit": "session-<N>.scope"}
    assert f.current == 120 and f.kind == "spike"


def test_threshold(make_config):
    cfg = make_config(
        [{"name": "auth", "type": "threshold", "by": ["hostname"], "threshold": 5}],
        baseline={"periods": 7},
    )
    table = [(NO_OFFSET, rows(a=4, b=12, c=50)), (r"^_time:1w offset 1d ", rows(b=14))]
    res, vl = run(cfg, table)
    assert [(f.key["hostname"], f.current) for f in res.findings] == [("c", 50), ("b", 12)]
    assert res.findings[1].baseline_mean == 2.0
    assert "| sort by (n desc) | limit 20000" in vl.queries[1]


def test_threshold_no_hits_skips_baseline(make_config):
    cfg = make_config([{"name": "auth", "type": "threshold", "threshold": 5}])
    res, vl = run(cfg, [(NO_OFFSET, [{"n": "1"}])])
    assert res.findings == [] and len(vl.queries) == 1


def test_patterns(make_config):
    check = {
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


def test_error_is_captured(make_config):
    class Broken:
        def query(self, q):
            raise RuntimeError("down")

    cfg = make_config([volume_check()])
    res = Runner(cfg, Broken()).run(cfg.checks[0])
    assert res.error == "RuntimeError: down" and res.findings == []
