# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Render the digest as Markdown (full report and short notification), HTML and JSON."""

from __future__ import annotations

import math
from dataclasses import dataclass
from html import escape
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime

    from .checks import CheckResult, Finding
    from .config import Config
    from .llm import Assessment

SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
LLM_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
# Counts from this size on are shown without decimals.
WHOLE_FROM = 100


@dataclass
class Digest:
    """Everything one run found, plus the LLM's assessment if any."""

    cfg: Config
    results: list[CheckResult]
    generated: datetime
    assessment: Assessment | None = None
    llm_error: str | None = None
    # Where the window ends; None means it ended when the digest was made.
    window_end: datetime | None = None

    @property
    def window_label(self) -> str:
        """The window in words, for the report and the LLM."""
        return self.cfg.window_label(self.window_end)

    @property
    def flagged(self) -> list[CheckResult]:
        """Checks with findings."""
        return [r for r in self.results if r.findings]

    @property
    def errors(self) -> list[CheckResult]:
        """Checks that failed to run."""
        return [r for r in self.results if r.error]

    @property
    def quiet(self) -> bool:
        """Whether there is nothing to report at all."""
        return not self.flagged and not self.errors

    @property
    def level(self) -> str:
        """Overall level: ok, low, medium or high.

        The LLM's verdict if there is one, else derived from the severity of
        the checks with findings.
        """
        if self.assessment:
            return self.assessment.overall
        if self.quiet:
            return "ok"
        worst = max((SEV_RANK[r.check.severity] for r in self.flagged), default=0)
        return ("low", "medium", "high")[worst]

    @property
    def finding_count(self) -> int:
        """Total number of findings."""
        return sum(len(r.findings) for r in self.results)

    def title(self, prefix: str = "vlogdigest") -> str:
        """Return the notification title, e.g. ``vlogdigest: 3 findings (high)``."""
        if self.quiet:
            return f"{prefix}: all quiet"
        n = self.finding_count
        text = f"{prefix}: {n} finding{'s' * (n != 1)} ({self.level})"
        if self.errors:
            text += f", {len(self.errors)} check{'s' * (len(self.errors) != 1)} failed"
        return text


def _num(x: float) -> str:
    if x >= WHOLE_FROM or float(x).is_integer():
        return f"{x:,.0f}".replace(",", " ")
    return f"{x:.1f}"


def _code(s: str) -> str:
    return "`" + s.replace("`", "'") + "`"


def finding_parts(f: Finding) -> tuple[str, str, str]:
    """Return a finding as (group, what happened, log message).

    The group is ``field=value ...`` or empty when there is no grouping, and
    the message is empty for findings that are not about a log pattern.
    """
    key = f.key_str()
    mean = f.baseline_mean or 0.0
    if f.kind in ("spike", "drop"):
        r, z = f.ratio, f.zscore
        extra = f"{r:.1f}×" if r is not None and math.isfinite(r) else ""
        if z is not None:
            extra += f", z {z:+.0f}"
        what = (
            f"{f.kind}: {_num(f.current)} lines vs "
            f"{_num(mean)} ± {_num(f.baseline_stdev or 0)} ({extra})"
        )
        return key, what, ""
    if f.kind == "silent":
        return key, f"silent: no lines, usually {_num(mean)}", ""
    if f.kind == "new_group":
        return key, f"new: {_num(f.current)} lines, none in baseline", ""
    if f.kind == "over_threshold":
        return key, f"{_num(f.current)} (usually {_num(mean)})", ""
    where = key if key != "(all)" else ""
    if f.kind == "new_pattern":
        return where, f"new, {_num(f.current)}×", f.message
    return where, f"{_num(f.current)}× (usually {_num(mean)})", f.message


def finding_line(f: Finding) -> str:
    """Return one finding as a Markdown list item's text.

    A log message goes on a line of its own, indented to stay in the item.
    """
    key, what, message = finding_parts(f)
    head = f"{_code(key)} {what}" if key else what
    if f.kind == "over_threshold":
        head = f"{_code(key)}: {what}"
    if message:
        return f"{head}:  \n  {_code(message)}"
    return head


def _assessment_md(a: Assessment, heading: str) -> list[str]:
    out = [heading, "", a.summary, ""]
    for it in a.items:
        out.append(f"- {LLM_ICON.get(it['severity'], '')} **{it['title']}**: {it['detail']}")
        if it["suggestion"]:
            out.append(f"  → {it['suggestion']}")
    out.append("")
    return out


def render_markdown(d: Digest) -> str:
    """Return the full report."""
    cfg = d.cfg
    out = [
        f"# vlogdigest {d.generated:%Y-%m-%d %H:%M %Z}".rstrip(),
        "",
        (
            f"Window: {d.window_label}; baseline {cfg.baseline_periods} × "
            f"{cfg.baseline_period} before it. "
            f"{d.finding_count} finding{'s' * (d.finding_count != 1)} in {len(d.flagged)} "
            f"of {len(d.results)} checks."
        ),
        "",
    ]
    if d.assessment:
        out += _assessment_md(d.assessment, f"## Assessment ({d.assessment.model})")
    elif d.llm_error:
        out += ["## Assessment", "", f"LLM triage failed: {d.llm_error}", ""]

    for r in d.results:
        if not r.findings and not r.error and not r.warnings:
            continue
        out.append(f"## {r.check.name} ({r.check.severity})")
        if r.check.description:
            out += ["", r.check.description.strip()]
        out.append("")
        if r.error:
            out += [f"**Check failed:** {r.error}", ""]
        out += [f"*Warning: {w}*" for w in r.warnings]
        if r.warnings:
            out.append("")
        out += [f"- {finding_line(f)}" for f in r.shown]
        if r.hidden:
            out.append(f"- … and {r.hidden} more")
        out.append("")

    quiet = [r.check.name for r in d.results if not (r.findings or r.error or r.warnings)]
    if quiet:
        out += ["## Nothing to report", "", ", ".join(quiet), ""]
    return "\n".join(out)


# Inline styles: many mail clients drop <style> blocks.
_FONT = "font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
_MONO = "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
_MUTED = "color:#6b7280"
_SEV_COLOR = {"info": "#2563eb", "warning": "#d97706", "critical": "#dc2626"}
_LEVEL_COLOR = {"high": "#dc2626", "medium": "#d97706", "low": "#ca8a04", "ok": "#16a34a"}


def _badge(text: str, color: str) -> str:
    return (
        f'<span style="display:inline-block;padding:1px 7px;border-radius:9px;'
        f'background:{color};color:#fff;font-size:12px;font-weight:600">{escape(text)}</span>'
    )


def _key_html(key: str) -> str:
    """Show ``field=value ...`` with the values stressed."""
    parts = []
    for item in key.split(" "):
        field_, eq, value = item.partition("=")
        if eq:
            parts.append(f'<span style="{_MUTED}">{escape(field_)}=</span><b>{escape(value)}</b>')
        else:
            parts.append(escape(item))
    return f'<span style="{_MONO};font-size:13px">{" ".join(parts)}</span>'


def _finding_html(f: Finding) -> str:
    key, what, message = finding_parts(f)
    head = f"{_key_html(key)} &nbsp;{escape(what)}" if key else escape(what)
    out = f'<li style="margin:0 0 10px">{head}'
    if message:
        # The patterns' placeholders are noise here: show them faintly.
        msg = escape(message).replace(
            "&lt;N&gt;",
            '<span style="color:#9ca3af">&lt;N&gt;</span>',
        )
        out += (
            f'<div style="{_MONO};font-size:12px;line-height:1.45;margin-top:4px;'
            f"padding:6px 9px;background:#f3f4f6;border-left:3px solid #d1d5db;"
            f'white-space:pre-wrap;word-break:break-word">{msg}</div>'
        )
    return out + "</li>"


def _assessment_html(d: Digest) -> list[str]:
    a = d.assessment
    if a is None:
        if not d.llm_error:
            return []
        return [
            "<h2>Assessment</h2>",
            f"<p>LLM triage failed: {escape(d.llm_error)}</p>",
        ]
    model = f'<span style="{_MUTED};font-weight:normal;font-size:14px">({escape(a.model)})</span>'
    out = [
        f'<h2 style="font-size:18px;margin:24px 0 8px">Assessment {model}</h2>',
        f'<p style="margin:0 0 12px">{escape(a.summary)}</p>',
    ]
    if a.items:
        out.append('<ul style="padding-left:20px;margin:0">')
        for it in a.items:
            icon = LLM_ICON.get(it["severity"], "")
            li = f"{icon} <b>{escape(it['title'])}</b>: {escape(it['detail'])}"
            if it["suggestion"]:
                li += f'<div style="{_MUTED};margin-top:3px">→ {escape(it["suggestion"])}</div>'
            out.append(f'<li style="margin:0 0 10px">{li}</li>')
        out.append("</ul>")
    return out


def render_html(d: Digest) -> str:
    """Return the full report as an HTML document for e-mail."""
    cfg = d.cfg
    title = f"vlogdigest {d.generated:%Y-%m-%d %H:%M %Z}".rstrip()
    meta = (
        f"Window: {d.window_label}; baseline {cfg.baseline_periods} × "
        f"{cfg.baseline_period} before it. "
        f"{d.finding_count} finding{'s' * (d.finding_count != 1)} in {len(d.flagged)} "
        f"of {len(d.results)} checks."
    )
    out = [
        "<!DOCTYPE html>",
        '<html><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{escape(title)}</title></head>",
        (
            f'<body style="margin:0;padding:16px;{_FONT};font-size:14px;line-height:1.5;'
            f'color:#111827;background:#fff">'
        ),
        '<div style="max-width:860px;margin:0 auto">',
        (
            f'<h1 style="font-size:22px;margin:0 0 4px">{escape(title)} '
            f"{_badge(d.level, _LEVEL_COLOR.get(d.level, '#6b7280'))}</h1>"
        ),
        f'<p style="{_MUTED};margin:0 0 8px">{escape(meta)}</p>',
        *_assessment_html(d),
    ]
    for r in d.results:
        if not r.findings and not r.error and not r.warnings:
            continue
        sev = r.check.severity
        out.append(
            f'<h2 style="font-size:18px;margin:28px 0 4px;padding-top:12px;'
            f'border-top:1px solid #e5e7eb">{escape(r.check.name)} '
            f"{_badge(sev, _SEV_COLOR.get(sev, '#6b7280'))}</h2>",
        )
        if r.check.description:
            out.append(
                f'<p style="{_MUTED};margin:0 0 10px">{escape(r.check.description.strip())}</p>'
            )
        if r.error:
            out.append(f'<p style="color:#dc2626"><b>Check failed:</b> {escape(r.error)}</p>')
        out += [f'<p style="color:#d97706"><i>Warning: {escape(w)}</i></p>' for w in r.warnings]
        if r.shown or r.hidden:
            out.append('<ul style="padding-left:20px;margin:0">')
            out += [_finding_html(f) for f in r.shown]
            if r.hidden:
                out.append(f'<li style="{_MUTED}">… and {r.hidden} more</li>')
            out.append("</ul>")

    quiet = [r.check.name for r in d.results if not (r.findings or r.error or r.warnings)]
    if quiet:
        out += [
            (
                '<h2 style="font-size:18px;margin:28px 0 4px;padding-top:12px;'
                'border-top:1px solid #e5e7eb">Nothing to report</h2>'
            ),
            f'<p style="{_MUTED};margin:0">{escape(", ".join(quiet))}</p>',
        ]
    out += ["</div>", "</body></html>", ""]
    return "\n".join(out)


def render_short(d: Digest, max_bytes: int = 3800, per_check: int = 5) -> str:
    """Return a compact version for push notifications (ntfy's limit is 4096 bytes)."""
    if d.quiet:
        return f"All {len(d.results)} checks quiet ({d.window_label})."
    out: list[str] = []
    if d.assessment:
        out += _assessment_md(d.assessment, "")[1:]
    elif d.llm_error:
        out += [f"(LLM triage failed: {d.llm_error[:200]})", ""]
    for r in d.results:
        if r.error:
            out.append(f"**{r.check.name}** failed: {r.error[:200]}")
        if r.findings:
            out.append(f"**{r.check.name}**")
            out += [f"- {finding_line(f)}" for f in r.findings[:per_check]]
            if len(r.findings) > per_check:
                out.append(f"- … {len(r.findings) - per_check} more")
    text = "\n".join(out).strip()
    if len(text.encode()) > max_bytes:
        cut = text.encode()[: max_bytes - 40].decode("utf-8", "ignore")
        text = cut[: cut.rfind("\n")] + "\n\n… (truncated, see full report)"
    return text


def to_json(d: Digest) -> dict[str, Any]:
    """Return the digest as plain data, as written to ``output.json``."""
    return {
        "generated": d.generated.isoformat(),
        "window": d.cfg.window,
        "window_end": d.window_end.isoformat() if d.window_end else None,
        "baseline": {"periods": d.cfg.baseline_periods, "period": d.cfg.baseline_period},
        "level": d.level,
        "assessment": d.assessment.to_dict() if d.assessment else None,
        "llm_error": d.llm_error,
        "checks": [
            {
                "name": r.check.name,
                "type": r.check.type,
                "severity": r.check.severity,
                "error": r.error,
                "warnings": r.warnings,
                "findings": [f.to_dict() for f in r.findings],
            }
            for r in d.results
        ],
    }
