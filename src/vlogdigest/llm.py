# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Triage of the findings by an LLM served by Ollama.

The model sees the findings computed by the checks, with a couple of example
lines each, and the rows of summary checks; it answers with JSON in a fixed
schema (Ollama structured outputs). With ``redact`` on, addresses, e-mails
and the like are replaced by placeholders first, in the example lines too.
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx
import ollama

from .redact import Redactor
from .tls import ssl_context

if TYPE_CHECKING:
    from .checks import CheckResult, Finding
    from .config import JSON, Config, LLMConfig

log = logging.getLogger(__name__)

LEVELS = ("ok", "low", "medium", "high")
# Example lines per finding for the model, and their length: enough to see
# what happened without filling the context.
LLM_SAMPLES = 2
LLM_SAMPLE_LEN = 300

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
the logs of {window} with a baseline of {baseline} and produced the \
findings below. Your job is to decide what needs the operator's attention.

Finding kinds:
- spike / drop: log volume of a group far above or below its baseline mean
- silent: a group that logged in every baseline period sent nothing at all
- new_group: a group that has no lines in the baseline
- over_threshold: count of matching lines (e.g. failed logins) at or above a limit
- new_pattern: an error message pattern not seen in the baseline
- pattern_spike: a known error pattern much more frequent than usual
Numbers and ids in messages are replaced by <N>. Values like <ip-1> are \
redacted placeholders; refer to them as they are. A finding may carry \
"first" and "last" (when its lines were logged) and "samples", a few of its \
actual log lines: use them to tell what happened.

"summaries" lists informational rows, such as successful logins per user \
and source. They are not problems by themselves; a row with "new": true \
was not seen in the baseline. Mention a row only if it looks unexpected \
(e.g. a login from an unusual source), as a low or medium item.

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
    """The model's verdict on a digest."""

    overall: str
    summary: str
    items: list[dict[str, str]] = field(default_factory=list)
    model: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return the assessment as plain data."""
        return {
            "overall": self.overall,
            "summary": self.summary,
            "items": self.items,
            "model": self.model,
        }


class LLMError(Exception):
    """The LLM triage failed."""


def _llm_finding(f: Finding) -> dict[str, Any]:
    """Return a finding for the model: no link, and at most a few short samples."""
    d = f.to_dict()
    d.pop("link", None)
    if f.samples:
        d["samples"] = [
            {"_time": s["_time"], "_msg": s["_msg"][:LLM_SAMPLE_LEN]}
            for s in f.samples[-LLM_SAMPLES:]
        ]
    return d


def _llm_summary(r: CheckResult) -> dict[str, Any]:
    s: dict[str, Any] = {"name": r.check.name}
    if r.check.description:
        s["description"] = r.check.description
    if r.error:
        s["error"] = r.error
    s["rows"] = [
        {"key": row.key, "count": row.current, **({"new": True} if row.is_new else {})}
        for row in r.shown_rows
    ]
    if r.hidden_rows:
        s["more_rows_not_shown"] = r.hidden_rows
    return s


def build_input(cfg: Config, results: list[CheckResult]) -> dict[str, Any]:
    """Return the findings as the JSON document the model gets."""
    checks = []
    quiet = []
    summaries = []
    for r in results:
        if r.check.type == "summary":
            summaries.append(_llm_summary(r))
            continue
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
        c["findings"] = [_llm_finding(f) for f in r.shown]
        if r.hidden:
            c["more_findings_not_shown"] = r.hidden
        checks.append(c)
    data: dict[str, Any] = {"checks": checks, "checks_without_findings": quiet}
    if summaries:
        data["summaries"] = summaries
    if cfg.llm.context.strip():
        data["environment"] = cfg.llm.context.strip()
    return data


def request_headers(llm: LLMConfig) -> dict[str, str]:
    """Return the auth and custom headers for Ollama.

    The key is lowercase on purpose: the ollama client only keeps its own
    OLLAMA_API_KEY handling out of the way for a lowercase ``authorization``.
    """
    headers: dict[str, str] = {}
    if llm.api_key:
        headers["authorization"] = f"Bearer {llm.api_key}"
    elif llm.username:
        cred = base64.b64encode(f"{llm.username}:{llm.password}".encode()).decode()
        headers["authorization"] = f"Basic {cred}"
    for k, v in llm.headers.items():
        headers[k.lower() if k.lower() == "authorization" else k] = v
    return headers


def make_client(llm: LLMConfig, transport: httpx.BaseTransport | None = None) -> ollama.Client:
    """Return an Ollama client; ``transport`` is for tests."""
    return ollama.Client(
        host=llm.url,
        headers=request_headers(llm),
        timeout=llm.timeout,
        verify=ssl_context(llm.ca_file, verify=llm.verify_tls),
        transport=transport,
    )


def chat(client: ollama.Client, llm: LLMConfig, model: str, system: str, user: str) -> JSON:
    """Ask ``model`` and return its answer, parsed as JSON."""
    try:
        reply = client.chat(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            format=SCHEMA,
            options={"temperature": llm.temperature, "num_ctx": llm.num_ctx},
            think=llm.think,
            keep_alive=llm.keep_alive,
            stream=False,
        )
    except ollama.ResponseError as e:
        msg = f"{model}: HTTP {e.status_code}: {str(e.error)[:300]}"
        raise LLMError(msg) from e
    except (ollama.RequestError, httpx.HTTPError, ConnectionError, ValueError) as e:
        # ValueError covers replies that are not JSON or not a chat response.
        msg = f"{model}: {e}"
        raise LLMError(msg) from e
    content = reply.message.content or ""
    try:
        return json.loads(content)
    except json.JSONDecodeError as e:
        msg = f"{model}: answer is not JSON: {content[:200]!r}"
        raise LLMError(msg) from e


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


def validate_answer(out: JSON) -> dict[str, Any]:
    """Check the answer against the schema, repairing what can be repaired."""
    if not isinstance(out, dict) or not isinstance(out.get("summary"), str):
        msg = "answer does not match the schema"
        raise LLMError(msg)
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
            },
        )
    out["items"] = items
    return out


def assess(
    cfg: Config,
    results: list[CheckResult],
    client: ollama.Client | None = None,
    *,
    window_label: str | None = None,
) -> Assessment:
    """Ask the configured models in turn; raise LLMError if all fail."""
    llm = cfg.llm
    client = client or make_client(llm)
    data = build_input(cfg, results)
    redactor = Redactor(llm.redact_patterns) if llm.redact else None
    if redactor:
        data = redactor.obj(data)
    system = SYSTEM_PROMPT.format(
        window=window_label or cfg.window_label(None),
        baseline=f"{cfg.baseline_periods} × {cfg.baseline_period}",
    )
    user = "Findings:\n" + json.dumps(data, indent=1, ensure_ascii=False)
    log.debug("llm input: %d characters", len(user))

    errors = []
    for model in [llm.model, *llm.fallback_models]:
        try:
            out = validate_answer(chat(client, llm, model, system, user))
        except LLMError as e:
            msg = str(e) if str(e).startswith(f"{model}:") else f"{model}: {e}"
            log.warning("llm: %s", msg)
            errors.append(msg)
            continue
        if redactor:
            out = redactor.restore(out)
        return Assessment(out["overall"], out["summary"], out["items"], model)
    raise LLMError("; ".join(errors))
