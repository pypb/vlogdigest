from datetime import UTC, datetime

import pytest

from vlogdigest import llm
from vlogdigest.checks import CheckResult, Finding
from vlogdigest.report import Digest, render_markdown, render_short, to_json


@pytest.fixture
def digest(make_config):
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


def test_level_without_llm(digest):
    assert digest.level == "high"
    assert digest.finding_count == 2 and not digest.quiet


def test_render(digest):
    md = render_markdown(digest)
    assert "`hostname=db1` silent: no lines, usually 120" in md
    assert "`hostname=10.1.2.3` spike: 5 000 lines vs 100 ± 20 (50.0×, z +245)" in md
    assert "## Nothing to report\n\nquiet" in md
    short = render_short(digest)
    assert short.startswith("**vol**")
    assert to_json(digest)["checks"][0]["findings"][0]["kind"] == "silent"


def test_short_truncates(digest):
    digest.results[0].findings *= 200
    out = render_short(digest, max_bytes=500, per_check=1000)
    assert len(out.encode()) <= 500 and out.endswith("(truncated, see full report)")


def test_assess_falls_back_and_restores_redaction(digest, monkeypatch):
    seen = []

    def fake_chat(cfg, model, system, user):
        seen.append((model, user))
        if model == "m1":
            raise llm.LLMError("m1: boom")
        return {
            "overall": "high",
            "summary": "db1 went quiet.\n\n- list junk",
            "items": [
                {"severity": "high", "title": "spike on <ip-1>", "detail": "d", "suggestion": "s"},
                {"title": ""},
            ],
        }

    monkeypatch.setattr(llm, "_chat", fake_chat)
    a = llm.assess(digest.cfg, digest.results)
    assert [m for m, _ in seen] == ["m1", "m2"]
    assert "10.1.2.3" not in seen[0][1] and "<ip-1>" in seen[0][1]
    assert a.model == "m2" and a.summary == "db1 went quiet."
    assert a.items == [
        {"severity": "high", "title": "spike on 10.1.2.3", "detail": "d", "suggestion": "s"}
    ]


def test_assess_all_fail(digest, monkeypatch):
    def fail(cfg, model, system, user):
        raise llm.LLMError(f"{model}: down")

    monkeypatch.setattr(llm, "_chat", fail)
    with pytest.raises(llm.LLMError, match="m1: down; m2: down"):
        llm.assess(digest.cfg, digest.results)


def test_validate_repairs():
    out = llm._validate(
        {"overall": "weird", "summary": "x" * 2000, "items": [{"title": "t", "severity": "?"}]}
    )
    assert out["overall"] == "medium"
    assert len(out["summary"]) <= llm.MAX_SUMMARY + 1
    assert out["items"][0]["severity"] == "medium"
    with pytest.raises(llm.LLMError):
        llm._validate({"items": []})
