# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Baseline scaling, silence, truncation, config coercion and CLI robustness."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

import pytest
from conftest import FakeVL

from vlogdigest import cli
from vlogdigest.checks import Runner
from vlogdigest.config import ConfigError

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import MakeConfig

    from vlogdigest.config import JSON


def test_threshold_baseline_scaled_to_window(make_config: MakeConfig) -> None:
    """A 1h window is compared with the mean per hour of the baseline."""
    cfg = make_config(
        [{"name": "t", "type": "threshold", "by": ["hostname"], "threshold": 1}],
        window="1h",
        baseline={"periods": 7, "period": "1d"},
    )
    vl = FakeVL(
        [
            (r"^_time:1h \(", [{"hostname": "a", "n": "10"}]),
            (r"^_time:1w offset 1h ", [{"hostname": "a", "n": "336"}]),
        ]
    )
    [f] = Runner(cfg, vl).run(cfg.checks[0]).findings
    assert f.baseline_mean == 2.0  # 336 lines in 168 hours


def test_silent_needs_every_period(make_config: MakeConfig) -> None:
    """Only groups that logged in every baseline period can go silent."""
    check = {"name": "v", "type": "volume", "by": ["hostname"], "silent_min": 1}
    cfg = make_config([check], baseline={"periods": 3})
    table = [
        (r"^_time:1d \(", []),
        (r"offset 1d ", [{"hostname": "once", "n": "900"}, {"hostname": "always", "n": "5"}]),
        (r"offset [23]d ", [{"hostname": "always", "n": "5"}]),
    ]
    res = Runner(cfg, FakeVL(table)).run(cfg.checks[0])
    assert [(f.key["hostname"], f.kind) for f in res.findings] == [("always", "silent")]


def test_truncated_current_suppresses_silence(make_config: MakeConfig) -> None:
    """A truncated current query warns instead of reporting silence."""
    check = {"name": "v", "type": "volume", "by": ["hostname"], "limit": 2}
    cfg = make_config([check], baseline={"periods": 1})
    table = [
        (r"^_time:1d \(", [{"hostname": "a", "n": "9"}, {"hostname": "b", "n": "9"}]),
        (r"offset 1d ", [{"hostname": "a", "n": "9"}, {"hostname": "c", "n": "1"}]),
    ]
    res = Runner(cfg, FakeVL(table)).run(cfg.checks[0])
    assert res.warnings == ["a query hit its limit of 2 groups; results may be incomplete"]
    assert all(f.kind != "silent" for f in res.findings)


def test_config_coercion_and_limits(make_config: MakeConfig) -> None:
    """Strings become lists; out-of-range numbers and bad sections fail."""
    cfg = make_config([{"name": "a", "type": "volume", "by": "hostname", "ignore": "x"}])
    assert cfg.checks[0].by == ["hostname"]
    assert cfg.checks[0].ignore == ["x"]
    bad: dict[str, JSON]
    for bad in (
        {"ratio": 1},
        {"spike_ratio": 0.5},
        {"limit": 0},
        {"threshold": "5"},
        {"by": {"a": 1}},
    ):
        with pytest.raises(ConfigError, match="check a"):
            make_config([{"name": "a", "type": "volume", **bad}])
    with pytest.raises(ConfigError, match="periods"):
        make_config([{"name": "a", "type": "volume"}], baseline={"periods": "x"})
    with pytest.raises(ConfigError, match="baseline"):
        make_config([{"name": "a", "type": "volume"}], baseline={"days": 7})
    with pytest.raises(ConfigError, match="list"):
        make_config({"name": "a", "type": "volume"})


def test_cli_sends_digest_when_llm_crashes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A crashing LLM and an unwritable output file still send the digest."""
    out = tmp_path / "hook.json"
    hook = f"import sys; open({str(out)!r}, 'w').write(sys.stdin.read())"
    cfg: JSON = {
        "victorialogs": {"url": "http://vl"},
        "baseline": {"periods": 1},
        "checks": [{"name": "v", "type": "volume", "by": ["hostname"]}],
        "llm": {"enabled": True, "model": "m"},
        "notify": {"script": [sys.executable, "-c", hook]},
        "output": {"json": str(tmp_path / "ro" / "x.json")},
    }
    path = tmp_path / "config.yaml"
    path.write_text(json.dumps(cfg))
    (tmp_path / "ro").write_text("not a directory")  # makes the output write fail
    fake = FakeVL([(r"offset", [{"hostname": "h", "n": "5"}])])
    monkeypatch.setattr(cli, "VictoriaLogs", lambda _cfg: fake)

    def boom(*_args: object, **_kwargs: object) -> None:
        msg = "model exploded"
        raise RuntimeError(msg)

    monkeypatch.setattr(cli, "assess", boom)
    assert cli.main(["-c", str(path)]) == cli.EXIT_PARTIAL
    sent = json.loads(out.read_text())
    assert sent["llm_error"] == "RuntimeError: model exploded"
    assert sent["checks"][0]["findings"][0]["kind"] == "silent"


def test_cli_config_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A config error exits with code 2 and says why."""
    p = tmp_path / "c.yaml"
    p.write_text("checks: []\nvictorialogs: {url: x}\n")
    assert cli.main(["-c", str(p)]) == cli.EXIT_CONFIG
    assert "at least one check" in capsys.readouterr().err
