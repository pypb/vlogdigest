# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Render the digest as Markdown (full report and short notification) and JSON."""

from __future__ import annotations

import math
from dataclasses import dataclass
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


def finding_line(f: Finding) -> str:
    """Return one finding as a line of Markdown."""
    key = _code(f.key_str())
    mean = f.baseline_mean or 0.0
    if f.kind in ("spike", "drop"):
        r, z = f.ratio, f.zscore
        extra = f"{r:.1f}×" if r is not None and math.isfinite(r) else ""
        if z is not None:
            extra += f", z {z:+.0f}"
        return (
            f"{key} {f.kind}: {_num(f.current)} lines vs "
            f"{_num(mean)} ± {_num(f.baseline_stdev or 0)} ({extra})"
        )
    if f.kind == "silent":
        return f"{key} silent: no lines, usually {_num(mean)}"
    if f.kind == "new_group":
        return f"{key} new: {_num(f.current)} lines, none in baseline"
    if f.kind == "over_threshold":
        return f"{key}: {_num(f.current)} (usually {_num(mean)})"
    where = f"{key} " if f.key_str() != "(all)" else ""
    if f.kind == "new_pattern":
        return f"{where}new, {_num(f.current)}×: {_code(f.message)}"
    return f"{where}{_num(f.current)}× (usually {_num(mean)}): {_code(f.message)}"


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
