# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Render the digest as Markdown (full report and short notification), HTML and JSON."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from html import escape
from typing import TYPE_CHECKING, Any

from .checks import parse_time

if TYPE_CHECKING:
    from datetime import datetime

    from .checks import CheckResult, Finding
    from .config import Config
    from .llm import Assessment

SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
LLM_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
# Counts from this size on are shown without decimals.
WHOLE_FROM = 100
# Example lines longer than this are cut in the report.
SAMPLE_SHOW_LEN = 300
# Terminal colours some apps (Home Assistant, Traefik) log.
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# A window of at most a day that ends at midnight is one date: times
# without it are enough.
ONE_DAY = 86400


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
    def summaries(self) -> list[CheckResult]:
        """The summary checks, which list rows instead of flagging findings."""
        return [r for r in self.results if r.check.type == "summary"]

    @property
    def quiet_checks(self) -> list[str]:
        """Names of the (non-summary) checks with nothing to report."""
        return [
            r.check.name
            for r in self.results
            if r.check.type != "summary" and not (r.findings or r.error or r.warnings)
        ]

    def when(self, t: datetime | str | None, *, seconds: bool = True) -> str:
        """Format a time in the configured zone, with the date unless the window is one day."""
        if isinstance(t, str):
            t = parse_time(t)
        if t is None:
            return ""
        local = t.astimezone(self.cfg.tz)
        clock = "%H:%M:%S" if seconds else "%H:%M"
        if self.window_end is not None and self.cfg.window_s <= ONE_DAY:
            return local.strftime(clock)
        return local.strftime(f"%m-%d {clock}")

    def span(self, f: Finding) -> str:
        """Return when a finding's lines were logged: ``03:02–05:10``, or one time."""
        first = self.when(f.first, seconds=False)
        last = self.when(f.last, seconds=False)
        if not first:
            return last
        return first if first == last or not last else f"{first}–{last}"

    @property
    def reported(self) -> list[CheckResult]:
        """The non-summary checks with something to say, the most severe first."""
        shown = [
            r
            for r in self.results
            if r.check.type != "summary" and (r.findings or r.error or r.warnings)
        ]
        return sorted(shown, key=lambda r: -SEV_RANK[r.check.severity])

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


def shown_samples(f: Finding) -> list[dict[str, str]]:
    """Return the example lines worth showing, oldest first.

    A pattern finding shows only its latest line: that is the pattern with
    real values, so it replaces the pattern rather than repeating it. Lines
    that say the same as one already shown are left out.
    """
    samples = f.samples[-1:] if f.message else f.samples
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for s in samples:
        msg = _clip(s.get("_msg", ""))
        if msg and msg not in seen:
            seen.add(msg)
            out.append({"_time": s.get("_time", ""), "_msg": msg})
    return out


def _clip(msg: str) -> str:
    msg = " ".join(ANSI_RE.sub("", msg).split())
    if len(msg) > SAMPLE_SHOW_LEN:
        msg = msg[: SAMPLE_SHOW_LEN - 1] + "…"
    return msg


def finding_md(d: Digest, f: Finding) -> list[str]:
    """Return a finding as a Markdown list item with its times, link and examples."""
    samples = shown_samples(f)
    if f.message and samples:
        # The real line says what the pattern says, with the values.
        key, what, _ = finding_parts(f)
        head = f"{_code(key)} {what}" if key else what
    else:
        head = finding_line(f)
    meta = [m for m in (d.span(f), f"[logs]({f.link})" if f.link else "") if m]
    if meta:
        head += " · " + " · ".join(meta)
    out = [f"- {head}"]
    if samples:
        out += ["", "  ```"]
        out += [f"  {_sample_text(d, s)}" for s in samples]
        out += ["  ```", ""]
    return out


def _sample_text(d: Digest, sample: dict[str, str]) -> str:
    return f"{d.when(sample.get('_time', ''))}  {sample['_msg']}".strip()


def _summary_columns(r: CheckResult) -> list[str]:
    """Return the by fields that have a value in at least one shown row."""
    return [f for f in r.check.by if any(row.key.get(f) for row in r.shown_rows)]


def summary_md(d: Digest, r: CheckResult) -> list[str]:
    """Return a summary check as a Markdown table."""
    out = [f"## {r.check.name}"]
    if r.check.description:
        out += ["", r.check.description.strip()]
    out.append("")
    if r.error:
        out += [f"**Check failed:** {r.error}", ""]
    out += [f"*Warning: {w}*" for w in r.warnings]
    if r.warnings:
        out.append("")
    if not r.rows:
        if not r.error:
            out += ["None in the window.", ""]
        return out
    cols = _summary_columns(r)
    out.append("| " + " | ".join([*cols, "count", "usually", "when", ""]) + " |")
    out.append("|" + "---|" * (len(cols) + 4))
    for row in r.shown_rows:
        cells = [_md_cell(row.key.get(c, "")) for c in cols]
        new = "**new**" if row.is_new else ""
        link = f"[logs]({row.link})" if row.link else ""
        extra = " ".join(x for x in (new, link) if x)
        usual = "–" if row.is_new else _num(row.baseline_mean or 0.0)
        out.append(
            "| " + " | ".join([*cells, _num(row.current), usual, d.span(row), extra]) + " |",
        )
    if r.hidden_rows:
        out.append(f"\n… and {r.hidden_rows} more")
    out.append("")
    return out


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|") if value else "–"


def _assessment_md(a: Assessment, heading: str) -> list[str]:
    out = [heading, "", a.summary, ""]
    for it in a.items:
        out.append(f"- {LLM_ICON.get(it['severity'], '')} **{it['title']}**: {it['detail']}")
        if it["suggestion"]:
            out.append(f"  → {it['suggestion']}")
    out.append("")
    return out


def _check_md(d: Digest, r: CheckResult) -> list[str]:
    out = [f"## {r.check.name} ({r.check.severity})"]
    if r.check.description:
        out += ["", r.check.description.strip()]
    out.append("")
    if r.error:
        out += [f"**Check failed:** {r.error}", ""]
    out += [f"*Warning: {w}*" for w in r.warnings]
    if r.warnings:
        out.append("")
    for f in r.shown:
        out += finding_md(d, f)
    if r.hidden:
        out.append(f"- … and {r.hidden} more")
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

    for r in d.reported:
        out += _check_md(d, r)

    for r in d.summaries:
        out += summary_md(d, r)

    if d.quiet_checks:
        out += ["## Nothing to report", "", ", ".join(d.quiet_checks), ""]
    return "\n".join(out)


# Inline styles: many mail clients drop <style> blocks.
_FONT = "font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
_MONO = "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
_MUTED = "color:#6b7280"
# Long values (URLs, IDs, MAC addresses) must wrap, or a phone shows the
# whole mail as a narrow column next to one wide line.
_WRAP = "overflow-wrap:anywhere;word-break:break-word"
_SEV_COLOR = {"info": "#2563eb", "warning": "#d97706", "critical": "#dc2626"}
_LEVEL_COLOR = {"high": "#dc2626", "medium": "#d97706", "low": "#ca8a04", "ok": "#16a34a"}
_H2 = "font-size:17px;margin:22px 0 2px;padding-top:10px;border-top:1px solid #e5e7eb"
_DESC = f"{_MUTED};font-size:13px;margin:0 0 8px"
_ITEM = f"margin:0 0 10px;{_WRAP}"


def _badge(text: str, color: str) -> str:
    return (
        f'<span style="display:inline-block;padding:0 6px;border-radius:9px;'
        f"background:{color};color:#fff;font-size:11px;font-weight:600;"
        f'vertical-align:middle">{escape(text)}</span>'
    )


def _anchor(r: CheckResult) -> str:
    return "check-" + "".join(c if c.isalnum() else "-" for c in r.check.name)


def _key_html(key: str) -> str:
    """Show ``field=value ...`` with the values stressed."""
    parts = []
    for item in key.split(" "):
        field_, eq, value = item.partition("=")
        if eq:
            parts.append(f'<span style="{_MUTED}">{escape(field_)}=</span><b>{escape(value)}</b>')
        else:
            parts.append(escape(item))
    return f'<span style="{_MONO};font-size:13px;{_WRAP}">{" ".join(parts)}</span>'


_BOX = (
    f"{_MONO};font-size:12px;line-height:1.4;margin-top:3px;padding:5px 8px;"
    f"background:#f5f5f5;border-left:3px solid #d1d5db;white-space:pre-wrap;{_WRAP}"
)
_LINK = "color:#2563eb;text-decoration:none"


def _link_html(url: str, text: str = "logs ↗") -> str:
    return f'<a href="{escape(url)}" style="{_LINK}">{escape(text)}</a>'


def _meta_html(d: Digest, f: Finding) -> str:
    meta = [escape(m) for m in (d.span(f),) if m]
    if f.link:
        meta.append(_link_html(f.link))
    if not meta:
        return ""
    return f'<span style="{_MUTED};font-size:12px;white-space:nowrap"> · {" · ".join(meta)}</span>'


def by_key(findings: list[Finding]) -> list[list[Finding]]:
    """Group findings with the same key, in the order each key first comes."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.key_str(), []).append(f)
    return list(groups.values())


def _group_html(d: Digest, group: list[Finding]) -> str:
    """Show findings with one key as one item: the key once, then each finding."""
    if len(group) == 1:
        return _finding_html(d, group[0])
    key, _, _ = finding_parts(group[0])
    parts = [_finding_body(d, f, indent=True) for f in group]
    return f'<li style="{_ITEM}">{_key_html(key)}{"".join(parts)}</li>'


def _finding_html(d: Digest, f: Finding) -> str:
    key, what, _ = finding_parts(f)
    head = f"{_key_html(key)} {escape(what)}" if key else escape(what)
    return f'<li style="{_ITEM}">{head}{_meta_html(d, f)}{_finding_body(d, f)}</li>'


def _finding_body(d: Digest, f: Finding, *, indent: bool = False) -> str:
    """Return the example lines (or the pattern); with indent, also what happened."""
    _, what, message = finding_parts(f)
    out = f'<div style="margin-top:4px">{escape(what)}{_meta_html(d, f)}</div>' if indent else ""
    samples = shown_samples(f)
    if message and not samples:
        # No example line: the pattern is all there is. Its placeholders
        # are noise here, so they show faintly.
        msg = escape(message).replace(
            "&lt;N&gt;",
            '<span style="color:#9ca3af">&lt;N&gt;</span>',
        )
        out += f'<div style="{_BOX}">{msg}</div>'
    if samples:
        lines = [
            f'<span style="{_MUTED}">{escape(d.when(s["_time"]))}</span> {escape(s["_msg"])}'
            for s in samples
        ]
        out += f'<div style="{_BOX}">{"<br>".join(lines)}</div>'
    return out


def _heading_html(r: CheckResult, badge: str = "") -> list[str]:
    out = [f'<h2 id="{_anchor(r)}" style="{_H2}">{escape(r.check.name)} {badge}</h2>']
    if r.check.description:
        out.append(f'<p style="{_DESC}">{escape(r.check.description.strip())}</p>')
    if r.error:
        out.append(f'<p style="color:#dc2626;{_WRAP}"><b>Check failed:</b> {escape(r.error)}</p>')
    out += [f'<p style="color:#d97706;{_WRAP}"><i>Warning: {escape(w)}</i></p>' for w in r.warnings]
    return out


def _summary_html(d: Digest, r: CheckResult) -> list[str]:
    """List a summary check's rows: one wrapping line each, no table.

    A table as wide as its longest row makes phones shrink the whole mail.
    """
    out = _heading_html(r)
    if not r.rows:
        if not r.error:
            out.append(f'<p style="{_MUTED};margin:0">None in the window.</p>')
        return out
    cols = _summary_columns(r)
    out.append(f'<p style="{_DESC}">{escape(" · ".join(cols))}</p>')
    out.append('<ul style="padding-left:18px;margin:0">')
    for row in r.shown_rows:
        values = " · ".join(
            f"<b>{escape(v)}</b>" if c == cols[0] else escape(v)
            for c in cols
            for v in (row.key.get(c, "") or "–",)
        )
        new = " " + _badge("new", "#2563eb") if row.is_new else ""
        usual = "" if row.is_new else f" (usually {_num(row.baseline_mean or 0.0)})"
        count = f'<span style="{_MUTED}"> ×{escape(_num(row.current))}{escape(usual)}</span>'
        out.append(
            f'<li style="margin:0 0 4px;{_WRAP}"><span style="{_MONO};font-size:13px">'
            f"{values}</span>{count}{new}{_meta_html(d, row)}</li>"
        )
    out.append("</ul>")
    if r.hidden_rows:
        out.append(f'<p style="{_MUTED};margin:4px 0 0">… and {r.hidden_rows} more</p>')
    return out


def _assessment_html(d: Digest) -> list[str]:
    a = d.assessment
    if a is None:
        if not d.llm_error:
            return []
        return [
            f'<h2 style="{_H2}">Assessment</h2>',
            f'<p style="{_WRAP}">LLM triage failed: {escape(d.llm_error)}</p>',
        ]
    model = f'<span style="{_MUTED};font-weight:normal;font-size:13px">({escape(a.model)})</span>'
    out = [
        f'<h2 style="{_H2}">Assessment {model}</h2>',
        f'<p style="margin:0 0 10px">{escape(a.summary)}</p>',
    ]
    if a.items:
        out.append('<ul style="padding-left:18px;margin:0">')
        for it in a.items:
            icon = LLM_ICON.get(it["severity"], "")
            li = f"{icon} <b>{escape(it['title'])}</b>: {escape(it['detail'])}"
            if it["suggestion"]:
                li += f'<div style="{_MUTED};margin-top:2px">→ {escape(it["suggestion"])}</div>'
            out.append(f'<li style="{_ITEM}">{li}</li>')
        out.append("</ul>")
    return out


def _overview_html(d: Digest) -> list[str]:
    """One line per section with its count, linking to it: a table of contents."""
    items = []
    for r in d.reported:
        n = len(r.findings)
        label = "failed" if r.error and not n else str(n)
        color = _SEV_COLOR.get(r.check.severity, "#6b7280")
        items.append(
            f'<a href="#{_anchor(r)}" style="{_LINK}">{escape(r.check.name)}</a>'
            f' <b style="color:{color}">{escape(label)}</b>'
        )
    for r in d.summaries:
        new = sum(row.is_new for row in r.rows)
        extra = f', <b style="color:#2563eb">{new} new</b>' if new else ""
        items.append(
            f'<a href="#{_anchor(r)}" style="{_LINK}">{escape(r.check.name)}</a>'
            f' <span style="{_MUTED}">{len(r.rows)}</span>{extra}'
        )
    if not items:
        return []
    return [f'<p style="margin:0 0 4px;line-height:1.8">{" &nbsp;·&nbsp; ".join(items)}</p>']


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
            f'<body style="margin:0;padding:12px;{_FONT};font-size:14px;line-height:1.45;'
            f'color:#111827;background:#fff">'
        ),
        '<div style="max-width:760px;margin:0 auto">',
        (
            f'<h1 style="font-size:20px;margin:0 0 4px">{escape(title)} '
            f"{_badge(d.level, _LEVEL_COLOR.get(d.level, '#6b7280'))}</h1>"
        ),
        f'<p style="{_DESC}">{escape(meta)}</p>',
        *_overview_html(d),
        *_assessment_html(d),
    ]
    for r in d.reported:
        sev = r.check.severity
        out += _heading_html(r, _badge(sev, _SEV_COLOR.get(sev, "#6b7280")))
        if r.shown or r.hidden:
            out.append('<ul style="padding-left:18px;margin:0">')
            out += [_group_html(d, g) for g in by_key(r.shown)]
            if r.hidden:
                out.append(f'<li style="{_MUTED}">… and {r.hidden} more</li>')
            out.append("</ul>")

    for r in d.summaries:
        out += _summary_html(d, r)

    if d.quiet_checks:
        out += [
            f'<h2 style="{_H2}">Nothing to report</h2>',
            f'<p style="{_MUTED};margin:0">{escape(", ".join(d.quiet_checks))}</p>',
        ]
    out += ["</div>", "</body></html>", ""]
    return "\n".join(out)


def _new_rows_short(d: Digest, per_check: int) -> list[str]:
    """List the summary rows not seen in the baseline: those are worth a push."""
    out = []
    for r in d.summaries:
        new = [row for row in r.rows if row.is_new]
        if new:
            out.append(f"**{r.check.name}**: {len(new)} new")
            out += [f"- {_code(row.key_str())}: {_num(row.current)}" for row in new[:per_check]]
            if len(new) > per_check:
                out.append(f"- … {len(new) - per_check} more")
    return out


def render_short(d: Digest, max_bytes: int = 3800, per_check: int = 5) -> str:
    """Return a compact version for push notifications (ntfy's limit is 4096 bytes)."""
    if d.quiet:
        quiet = f"All {len(d.results) - len(d.summaries)} checks quiet ({d.window_label})."
        return "\n".join([quiet, *_new_rows_short(d, per_check)])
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
    out += _new_rows_short(d, per_check)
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
                **({"rows": [f.to_dict() for f in r.rows]} if r.check.type == "summary" else {}),
            }
            for r in d.results
        ],
    }
