"""Triage of the findings by an LLM served by Ollama.

The model only sees the findings computed by the checks, never raw logs, and
answers with JSON in a fixed schema (Ollama structured outputs).
"""

from __future__ import annotations

import base64
import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .checks import CheckResult
from .config import Config, LLMConfig
from .redact import Redactor
from .tls import ssl_context

log = logging.getLogger(__name__)

LEVELS = ("ok", "low", "medium", "high")

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "overall": {"type": "string", "enum": list(LEVELS)},
        "summary": {
            "type": "string",
            "description": "At most three plain sentences, no lists or headings.",
        },
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "suggestion": {"type": "string"},
                },
                "required": ["severity", "title", "detail", "suggestion"],
            },
        },
    },
    "required": ["overall", "summary", "items"],
}

SYSTEM_PROMPT = """\
You are an experienced site reliability engineer reviewing the daily log \
digest of a small self-hosted environment. A program has already compared \
the last {window} of logs with a baseline of {baseline} and produced the \
findings below. Your job is to decide what needs the operator's attention.

Finding kinds:
- spike / drop: log volume of a group far above or below its baseline mean
- silent: a group that logged in every baseline period sent nothing at all
- new_group: a group that has no lines in the baseline
- over_threshold: count of matching lines (e.g. failed logins) at or above a limit
- new_pattern: an error message pattern not seen in the baseline
- pattern_spike: a known error pattern much more frequent than usual
Numbers and ids in messages are replaced by <N>. Values like <ip-1> are \
redacted placeholders; refer to them as they are.

Rules:
- Only use the data given. Do not invent hosts, services or events.
- Group related findings into one item (e.g. a silent host and its services).
- Order items by importance. Leave out findings that are plainly harmless \
noise, but mention in the summary that you did.
- severity high: likely outage, data loss or security incident; medium: \
should be looked at within a day or two; low: worth knowing.
- overall is the highest item severity, or "ok" when nothing needs attention.
- summary is at most three plain sentences: no lists, headings or next \
steps. Everything specific belongs in items.
- detail is one or two sentences. suggestion is one concrete next step \
(what to check, a query to run).
- A check that failed to run is itself worth a low item.
"""


@dataclass
class Assessment:
    overall: str
    summary: str
    items: list[dict[str, str]] = field(default_factory=list)
    model: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall": self.overall,
            "summary": self.summary,
            "items": self.items,
            "model": self.model,
        }


class LLMError(Exception):
    pass


def build_input(cfg: Config, results: list[CheckResult]) -> dict[str, Any]:
    checks = []
    quiet = []
    for r in results:
        if not r.findings and not r.error:
            quiet.append(r.check.name)
            continue
        c: dict[str, Any] = {
            "name": r.check.name,
            "type": r.check.type,
            "configured_severity": r.check.severity,
        }
        if r.check.description:
            c["description"] = r.check.description
        if r.error:
            c["error"] = r.error
        if r.warnings:
            c["warnings"] = r.warnings
        c["findings"] = [f.to_dict() for f in r.shown]
        if r.hidden:
            c["more_findings_not_shown"] = r.hidden
        checks.append(c)
    data: dict[str, Any] = {"checks": checks, "checks_without_findings": quiet}
    if cfg.llm.context.strip():
        data["environment"] = cfg.llm.context.strip()
    return data


def request_headers(llm: LLMConfig) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if llm.api_key:
        headers["Authorization"] = f"Bearer {llm.api_key}"
    elif llm.username:
        cred = base64.b64encode(f"{llm.username}:{llm.password}".encode()).decode()
        headers["Authorization"] = f"Basic {cred}"
    return {**headers, **llm.headers}


def _chat(llm: LLMConfig, model: str, system: str, user: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": model,
        "stream": False,
        "format": SCHEMA,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": llm.temperature, "num_ctx": llm.num_ctx},
    }
    if llm.think is not None:
        body["think"] = llm.think
    if llm.keep_alive is not None:
        body["keep_alive"] = llm.keep_alive
    req = urllib.request.Request(
        llm.url.rstrip("/") + "/api/chat",
        data=json.dumps(body).encode(),
        headers=request_headers(llm),
    )
    ctx = ssl_context(llm.ca_file, llm.verify_tls)
    try:
        with urllib.request.urlopen(req, timeout=llm.timeout, context=ctx) as resp:
            reply = json.load(resp)
    except json.JSONDecodeError as e:
        raise LLMError(f"{model}: Ollama's reply is not JSON") from e
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise LLMError(f"{model}: HTTP {e.code}: {detail}") from e
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise LLMError(f"{model}: {e}") from e
    if not isinstance(reply, dict):
        raise LLMError(f"{model}: unexpected reply from Ollama")
    content = (reply.get("message") or {}).get("content", "")
    try:
        out = json.loads(content)
    except json.JSONDecodeError as e:
        raise LLMError(f"{model}: answer is not JSON: {content[:200]!r}") from e
    return out


MAX_SUMMARY = 600


def _clip_summary(text: str) -> str:
    """Keep the first paragraph, at most MAX_SUMMARY characters.

    Small models sometimes put the whole report into the summary despite
    the instructions; the items carry the details anyway.
    """
    s = text.strip().split("\n\n", 1)[0].strip().rstrip("}").strip()
    if len(s) > MAX_SUMMARY:
        cut = s[:MAX_SUMMARY]
        end = cut.rfind(". ")
        s = cut[: end + 1] if end > MAX_SUMMARY // 2 else cut.rstrip() + "…"
    return s


def _validate(out: Any) -> dict[str, Any]:
    if not isinstance(out, dict) or not isinstance(out.get("summary"), str):
        raise LLMError("answer does not match the schema")
    out["summary"] = _clip_summary(out["summary"])
    if out.get("overall") not in LEVELS:
        out["overall"] = "medium"
    items = []
    for it in out.get("items") or []:
        if not isinstance(it, dict) or not it.get("title"):
            continue
        sev = it.get("severity") if it.get("severity") in LEVELS[1:] else "medium"
        items.append(
            {
                "severity": sev,
                "title": str(it["title"]),
                "detail": str(it.get("detail", "")),
                "suggestion": str(it.get("suggestion", "")),
            }
        )
    out["items"] = items
    return out


def assess(cfg: Config, results: list[CheckResult]) -> Assessment:
    """Ask the configured models in turn; raise LLMError if all fail."""
    llm = cfg.llm
    data = build_input(cfg, results)
    redactor = Redactor(llm.redact_patterns) if llm.redact else None
    if redactor:
        data = redactor.obj(data)
    system = SYSTEM_PROMPT.format(
        window=cfg.window, baseline=f"{cfg.baseline_periods} × {cfg.baseline_period}"
    )
    user = "Findings:\n" + json.dumps(data, indent=1, ensure_ascii=False)
    log.debug("llm input: %d characters", len(user))

    errors = []
    for model in [llm.model, *llm.fallback_models]:
        try:
            out = _validate(_chat(llm, model, system, user))
        except LLMError as e:
            msg = str(e) if str(e).startswith(f"{model}:") else f"{model}: {e}"
            log.warning("llm: %s", msg)
            errors.append(msg)
            continue
        if redactor:
            out = redactor.restore(out)
        return Assessment(out["overall"], out["summary"], out["items"], model)
    raise LLMError("; ".join(errors))
