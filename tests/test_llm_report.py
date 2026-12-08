# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""LLM triage (with the model faked) and report rendering."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest

from vlogdigest import llm
from vlogdigest.checks import CheckResult, Finding
from vlogdigest.report import Digest, render_html, render_markdown, render_short, to_json

if TYPE_CHECKING:
    import ollama
    from conftest import MakeConfig

    from vlogdigest.config import JSON, LLMConfig


@pytest.fixture
def digest(make_config: MakeConfig) -> Digest:
    """Return a digest with two findings in a critical check and a quiet one."""
    cfg = make_config(
        [
            {"name": "vol", "type": "volume", "by": ["hostname"], "severity": "critical"},
            {"name": "quiet", "type": "threshold"},
        ],
        llm={"enabled": True, "model": "m1", "fallback_models": ["m2"]},
    )
    res = CheckResult(
        cfg.checks[0],
        [
            Finding("silent", {"hostname": "db1"}, 0, 120.0, 10.0),
            Finding("spike", {"hostname": "10.1.2.3"}, 5000, 100.0, 20.0),
        ],
    )
    return Digest(cfg, [res, CheckResult(cfg.checks[1])], datetime(2026, 1, 2, tzinfo=UTC))


def test_level_without_llm(digest: Digest) -> None:
    """Without an LLM, the level comes from the check severity."""
    assert digest.level == "high"
    assert digest.finding_count == 2
    assert not digest.quiet


def test_render(digest: Digest) -> None:
    """The report, the short version and the JSON contain the findings."""
    md = render_markdown(digest)
    assert "`hostname=db1` silent: no lines, usually 120" in md
    assert "`hostname=10.1.2.3` spike: 5 000 lines vs 100 ± 20 (50.0×, z +245)" in md
    assert "## Nothing to report\n\nquiet" in md
    assert render_short(digest).startswith("**vol**")
    assert to_json(digest)["checks"][0]["findings"][0]["kind"] == "silent"


def test_short_truncates(digest: Digest) -> None:
    """The short version stays within the byte limit."""
    digest.results[0].findings *= 200
    out = render_short(digest, max_bytes=500, per_check=1000)
    assert len(out.encode()) <= 500
    assert out.endswith("(truncated, see full report)")


def test_assess_falls_back_and_restores_redaction(
    digest: Digest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failing model is skipped; IPs are hidden from it and restored after."""
    seen: list[tuple[str, str]] = []

    def fake_chat(
        _client: ollama.Client,
        _cfg: LLMConfig,
        model: str,
        _system: str,
        user: str,
    ) -> JSON:
        seen.append((model, user))
        if model == "m1":
            msg = "m1: boom"
            raise llm.LLMError(msg)
        return {
            "overall": "high",
            "summary": "db1 went quiet.\n\n- list junk",
            "items": [
                {"severity": "high", "title": "spike on <ip-1>", "detail": "d", "suggestion": "s"},
                {"title": ""},
            ],
        }

    monkeypatch.setattr(llm, "chat", fake_chat)
    a = llm.assess(digest.cfg, digest.results)
    assert [m for m, _ in seen] == ["m1", "m2"]
    assert "10.1.2.3" not in seen[0][1]
    assert "<ip-1>" in seen[0][1]
    assert a.model == "m2"
    assert a.summary == "db1 went quiet."
    assert a.items == [
        {"severity": "high", "title": "spike on 10.1.2.3", "detail": "d", "suggestion": "s"},
    ]


def test_assess_all_fail(digest: Digest, monkeypatch: pytest.MonkeyPatch) -> None:
    """When every model fails, the errors of all of them are reported."""

    def fail(
        _client: ollama.Client,
        _cfg: LLMConfig,
        model: str,
        _system: str,
        _user: str,
    ) -> JSON:
        msg = f"{model}: down"
        raise llm.LLMError(msg)

    monkeypatch.setattr(llm, "chat", fail)
    with pytest.raises(llm.LLMError, match="m1: down; m2: down"):
        llm.assess(digest.cfg, digest.results)


def test_validate_repairs() -> None:
    """Bad levels are repaired and long summaries clipped; no summary is an error."""
    out = llm.validate_answer(
        {"overall": "weird", "summary": "x" * 2000, "items": [{"title": "t", "severity": "?"}]},
    )
    assert out["overall"] == "medium"
    assert len(out["summary"]) <= llm.MAX_SUMMARY + 1
    assert out["items"][0]["severity"] == "medium"
    with pytest.raises(llm.LLMError, match="schema"):
        llm.validate_answer({"items": []})


def test_render_html(make_config: MakeConfig) -> None:
    """Log messages get their own line, and everything is escaped in HTML."""
    cfg = make_config([{"name": "errs", "type": "patterns", "by": ["hostname"]}])
    f = Finding("new_pattern", {"hostname": "ha1"}, 4, 0.0, message="<b>boom</b> at <N>")
    d = Digest(cfg, [CheckResult(cfg.checks[0], [f])], datetime(2026, 1, 2, tzinfo=UTC))
    md = render_markdown(d)
    assert "- `hostname=ha1` new, 4×:  \n  `<b>boom</b> at <N>`" in md
    html = render_html(d)
    assert "<b>boom</b>" not in html
    assert "&lt;b&gt;boom&lt;/b&gt; at " in html
    assert "<b>ha1</b>" in html
