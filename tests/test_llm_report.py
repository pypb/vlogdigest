# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""LLM triage (with the model faked) and report rendering."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import httpx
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


def test_fit_input_trims_to_num_ctx(make_config: MakeConfig) -> None:
    """A big input loses its samples, then findings, until it fits."""
    cfg = make_config(
        [{"name": "pat", "type": "patterns", "max_findings": 50}],
        llm={"enabled": True, "model": "m1", "num_ctx": 3000, "answer_tokens": 1500},
    )
    sample = {"_time": "2026-01-02T03:04:05Z", "_msg": "error on web1: " + "x" * 400}
    findings = [
        Finding("new_pattern", {"hostname": f"web{i}"}, 10, message=f"failure <N> in step {i}")
        for i in range(50)
    ]
    for f in findings:
        f.samples = [sample, sample]
    res = CheckResult(cfg.checks[0], findings)

    full = json.dumps(llm.build_input(cfg, [res]))
    assert llm.estimate_tokens(full) > 3000
    user, _ = llm.fit_input(cfg, [res], "system")
    assert llm.estimate_tokens(user) <= 3000 - 1500 - llm.estimate_tokens("system")
    data = json.loads(user.removeprefix("Findings:\n"))
    shown = data["checks"][0]["findings"]
    assert len(shown) < 50
    assert data["checks"][0]["more_findings_not_shown"] == 50 - len(shown)
    assert all("samples" not in f for f in shown)

    # Small enough as it is: nothing is trimmed.
    user, _ = llm.fit_input(cfg, [CheckResult(cfg.checks[0], findings[:2])], "system")
    data = json.loads(user.removeprefix("Findings:\n"))
    assert len(data["checks"][0]["findings"][0]["samples"]) == 2


def test_chat_reports_cut_off_answer(make_config: MakeConfig) -> None:
    """An answer that hit the end of the context gets a clear error."""
    cfg = make_config([{"name": "t", "type": "threshold"}], llm={"enabled": True, "model": "m1"})

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "m1",
                "message": {"role": "assistant", "content": '{"overall": "hi'},
                "done": True,
                "done_reason": "length",
                "prompt_eval_count": 15000,
                "eval_count": 1384,
            },
        )

    client = llm.make_client(cfg.llm, transport=httpx.MockTransport(handler))
    with pytest.raises(llm.LLMError, match=r"cut off after 1384 tokens.*prompt of 15000"):
        llm.chat(client, cfg.llm, "m1", "s", "u")
