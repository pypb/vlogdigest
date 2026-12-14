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
# A rough, cautious token count: JSON full of log lines, numbers and
# punctuation runs at about 3 characters a token or more.
CHARS_PER_TOKEN = 3


@dataclass(frozen=True)
class InputLimits:
    """How much of each check the model gets."""

    samples: int = LLM_SAMPLES
    sample_len: int = LLM_SAMPLE_LEN
    max_findings: int | None = None  # per check, on top of its max_findings


# Tried in turn until the input fits: fewer and shorter samples first, then
# fewer findings per check (the rest only counted in more_findings_not_shown).
INPUT_LIMITS = (
    InputLimits(),
    InputLimits(samples=1, sample_len=200),
    InputLimits(samples=0),
    InputLimits(samples=0, max_findings=10),
    InputLimits(samples=0, max_findings=5),
    InputLimits(samples=0, max_findings=3),
)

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
was not seen in the baseline, "usual" is its mean count per window in the \
baseline. Mention a row only if it looks unexpected (e.g. a login from an \
unusual source, or a count many times its usual one), as a low or medium \
item.
A check with "count_is" counts that LogsQL stats function per group instead \
of log lines, e.g. count_uniq(dst_port) is the number of distinct ports.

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


def _llm_finding(f: Finding, lim: InputLimits) -> dict[str, Any]:
    """Return a finding for the model: no link, and at most a few short samples."""
    d = f.to_dict()
    d.pop("link", None)
    d.pop("samples", None)
    if f.samples and lim.samples:
        d["samples"] = [
            {"_time": s["_time"], "_msg": s["_msg"][: lim.sample_len]}
            for s in f.samples[-lim.samples :]
        ]
    return d


def _cap(items: list[Finding], lim: InputLimits) -> list[Finding]:
    return items if lim.max_findings is None else items[: lim.max_findings]


def _llm_row(row: Finding) -> dict[str, Any]:
    d: dict[str, Any] = {"key": row.key, "count": row.current}
    if row.is_new:
        d["new"] = True
    else:
        d["usual"] = round(row.baseline_mean or 0.0, 1)
    return d


def _llm_summary(r: CheckResult, lim: InputLimits) -> dict[str, Any]:
    s: dict[str, Any] = {"name": r.check.name}
    if r.check.description:
        s["description"] = r.check.description
    if r.error:
        s["error"] = r.error
    if not r.check.counts_lines:
        s["count_is"] = r.check.value
    rows = _cap(r.shown_rows, lim)
    s["rows"] = [_llm_row(row) for row in rows]
    if len(r.rows) > len(rows):
        s["more_rows_not_shown"] = len(r.rows) - len(rows)
    return s


def _llm_check(r: CheckResult, lim: InputLimits) -> dict[str, Any]:
    c: dict[str, Any] = {
        "name": r.check.name,
        "type": r.check.type,
        "configured_severity": r.check.severity,
    }
    if not r.check.counts_lines:
        c["count_is"] = r.check.value
    if r.check.description:
        c["description"] = r.check.description
    if r.error:
        c["error"] = r.error
    if r.warnings:
        c["warnings"] = r.warnings
    shown = _cap(r.shown, lim)
    c["findings"] = [_llm_finding(f, lim) for f in shown]
    if len(r.findings) > len(shown):
        c["more_findings_not_shown"] = len(r.findings) - len(shown)
    return c


def build_input(
    cfg: Config,
    results: list[CheckResult],
    limits: InputLimits | None = None,
) -> dict[str, Any]:
    """Return the findings as the JSON document the model gets."""
    lim = limits or InputLimits()
    checks = []
    quiet = []
    summaries = []
    for r in results:
        if r.check.type == "summary":
            summaries.append(_llm_summary(r, lim))
            continue
        if not r.findings and not r.error:
            quiet.append(r.check.name)
            continue
        checks.append(_llm_check(r, lim))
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
    if reply.done_reason == "length":
        msg = (
            f"{model}: answer cut off after {reply.eval_count} tokens, with a prompt of "
            f"{reply.prompt_eval_count} tokens in a context of {llm.num_ctx}: "
            "raise llm.num_ctx or llm.answer_tokens"
        )
        raise LLMError(msg)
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


def estimate_tokens(text: str) -> int:
    """Return a cautious estimate of the tokens in ``text``."""
    return len(text) // CHARS_PER_TOKEN + 1


def fit_input(
    cfg: Config,
    results: list[CheckResult],
    system: str,
) -> tuple[str, Redactor | None]:
    """Return the user message, trimmed to fit the context, and its redactor.

    The context must hold the system prompt, the input and the answer
    (``answer_tokens``, thinking included). If even the smallest input does
    not fit, it is sent anyway: the model's error then says so.
    """
    llm = cfg.llm
    budget = llm.num_ctx - llm.answer_tokens - estimate_tokens(system)
    for i, lim in enumerate(INPUT_LIMITS):
        data = build_input(cfg, results, lim)
        redactor = Redactor(llm.redact_patterns) if llm.redact else None
        if redactor:
            data = redactor.obj(data)
        user = "Findings:\n" + json.dumps(data, ensure_ascii=False)
        tokens = estimate_tokens(user)
        if tokens <= budget:
            break
        if i == len(INPUT_LIMITS) - 1:
            log.warning(
                "llm input of ~%d tokens does not fit the ~%d left in num_ctx %d",
                tokens,
                budget,
                llm.num_ctx,
            )
    if i:
        log.info("llm input trimmed to fit num_ctx: %s", lim)
    log.debug("llm input: %d characters, ~%d tokens", len(user), tokens)
    return user, redactor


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
    system = SYSTEM_PROMPT.format(
        window=window_label or cfg.window_label(None),
        baseline=f"{cfg.baseline_periods} × {cfg.baseline_period}",
    )
    user, redactor = fit_input(cfg, results, system)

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
