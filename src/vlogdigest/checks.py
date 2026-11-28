# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""The three check types.

volume     Log lines per group (e.g. per host) in the window, compared with
           the same window in each of the previous baseline periods. Flags
           spikes, drops, groups that went silent and new groups.
threshold  Lines matching a filter per group; flags groups at or above a
           fixed count (failed logins, OOM kills, ...).
patterns   Lines matching a filter, grouped by message pattern (numbers and
           ids collapsed). Flags patterns not seen in the baseline and
           patterns that are much more frequent than usual.
"""

from __future__ import annotations

import logging
import math
import statistics
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from .normalize import normalize
from .vlogs import stats_query, time_filter

if TYPE_CHECKING:
    from datetime import datetime

    from .config import CheckConfig, Config

log = logging.getLogger(__name__)

type Key = tuple[str, ...]

VOLUME_ORDER = {"silent": 0, "new_group": 1, "spike": 2, "drop": 3}


class LogQuerier(Protocol):
    """Anything that runs LogsQL queries, like ``vlogs.VictoriaLogs``."""

    def query(self, logsql: str) -> list[dict[str, Any]]:
        """Run a query and return its rows."""
        ...


@dataclass
class Finding:
    """One thing a check flagged."""

    kind: str  # spike, drop, silent, new_group, over_threshold, new_pattern, pattern_spike
    key: dict[str, str]
    current: int
    baseline_mean: float | None = None
    baseline_stdev: float | None = None
    message: str = ""

    @property
    def ratio(self) -> float | None:
        """Current count over the baseline mean; inf for something new."""
        if self.baseline_mean is None:
            return None
        if self.baseline_mean == 0:
            return math.inf if self.current else 1.0
        return self.current / self.baseline_mean

    @property
    def zscore(self) -> float | None:
        """Standard deviations from the baseline mean, if there is a spread."""
        if self.baseline_mean is None or not self.baseline_stdev:
            return None
        return (self.current - self.baseline_mean) / self.baseline_stdev

    def key_str(self) -> str:
        """Return the group as ``field=value ...``."""
        return " ".join(f"{k}={v}" for k, v in self.key.items() if v) or "(all)"

    def to_dict(self) -> dict[str, Any]:
        """Return the finding as plain data, with rounded numbers."""
        d: dict[str, Any] = {"kind": self.kind, "key": self.key, "current": self.current}
        if self.baseline_mean is not None:
            d["baseline_mean"] = round(self.baseline_mean, 1)
        if self.baseline_stdev is not None:
            d["baseline_stdev"] = round(self.baseline_stdev, 1)
        r = self.ratio
        if r is not None and math.isfinite(r):
            d["ratio"] = round(r, 2)
        z = self.zscore
        if z is not None:
            d["zscore"] = round(z, 1)
        if self.message:
            d["message"] = self.message
        return d


@dataclass
class CheckResult:
    """The outcome of one check."""

    check: CheckConfig
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    warnings: list[str] = field(default_factory=list)
    queries: int = 0

    @property
    def shown(self) -> list[Finding]:
        """The findings to show, at most ``max_findings``."""
        return self.findings[: self.check.max_findings]

    @property
    def hidden(self) -> int:
        """How many findings are not shown."""
        return max(0, len(self.findings) - self.check.max_findings)


def _group(
    rows: list[dict[str, Any]],
    check: CheckConfig,
    *,
    with_msg: bool = False,
) -> dict[Key, int]:
    """Sum the ``n`` column per (normalized) key."""
    out: dict[Key, int] = {}
    for row in rows:
        parts = []
        for f in check.by:
            v = str(row.get(f, ""))
            parts.append(normalize(v) if f in check.normalize_fields else v)
        if with_msg:
            parts.append(normalize(str(row.get("_msg", ""))))
        key = tuple(parts)
        out[key] = out.get(key, 0) + int(row.get("n", 0))
    return out


def _ignored(check: CheckConfig, key: Key) -> bool:
    if not check.ignore_re:
        return False
    text = " ".join(f"{f}={v}" for f, v in zip(check.by, key, strict=False) if v)
    if len(key) > len(check.by):
        text += " " + key[-1]
    return any(r.search(text) for r in check.ignore_re)


def classify_volume(check: CheckConfig, now: int, hist: list[int], *, complete: bool) -> str:
    """Return the finding kind for a volume group, or "" for nothing to report.

    ``complete`` is false when the current query hit its limit: then a
    missing group may just be a small one, so silence can't be told apart.
    """
    mean = statistics.fmean(hist)
    if now == 0 and mean > 0:
        # Silent: logged in every baseline period, nothing now.
        silent = complete and all(hist) and mean >= check.silent_min
        return "silent" if silent else ""
    if max(now, mean) < check.min_count:
        return ""
    if mean == 0:
        return "new_group"
    stdev = statistics.pstdev(hist)
    ratio = now / mean
    # pstdev is 0 when every baseline period had the same count; then any
    # change counts as significant.
    z = (now - mean) / stdev if stdev else math.copysign(math.inf, now - mean)
    if ratio >= check.ratio and z >= check.zscore:
        return "spike"
    if ratio <= 1 / check.ratio and -z >= check.zscore:
        return "drop"
    return ""


def _deviation(f: Finding) -> float:
    r = f.ratio or 1.0
    return abs(math.log(r)) if math.isfinite(r) and r > 0 else math.inf


class Runner:
    """Runs checks against VictoriaLogs."""

    def __init__(self, cfg: Config, client: LogQuerier, end: datetime | None = None) -> None:
        """Remember the time settings and the client.

        ``end`` is where the window ends; None means now.
        """
        self.client = client
        self.end = end
        self.window = cfg.window_s
        self.period = cfg.baseline_period_s
        self.periods = cfg.baseline_periods

    def run(self, check: CheckConfig) -> CheckResult:
        """Run one check; errors end up in the result, they are not raised."""
        res = CheckResult(check)
        try:
            fn = {"volume": self._volume, "threshold": self._threshold, "patterns": self._patterns}
            fn[check.type](check, res)
        except Exception as e:
            # One broken check must not stop the digest.
            log.exception("check %s failed", check.name)
            res.error = f"{type(e).__name__}: {e}"
        return res

    def _q(self, res: CheckResult, query: str, limit: int = 0) -> list[dict[str, Any]]:
        res.queries += 1
        rows = self.client.query(query)
        if limit and len(rows) >= limit:
            msg = f"a query hit its limit of {limit} groups; results may be incomplete"
            if msg not in res.warnings:
                res.warnings.append(msg)
                log.warning("check %s: %s", res.check.name, msg)
        return rows

    def _tf(self, window_s: int, offset_s: int = 0) -> str:
        return time_filter(window_s, offset_s, end=self.end)

    @staticmethod
    def _key_dict(check: CheckConfig, key: Key) -> dict[str, str]:
        return dict(zip(check.by, key, strict=True))

    # -- volume ----------------------------------------------------------

    def _volume(self, check: CheckConfig, res: CheckResult) -> None:
        def counts(offset: int) -> dict[Key, int]:
            q = stats_query(
                self._tf(self.window, offset),
                check.filter,
                by=check.by,
                pipes=check.pipes,
                limit=check.limit,
            )
            return _group(self._q(res, q, check.limit), check)

        current = counts(0)
        complete = not res.warnings
        baseline = [counts(k * self.period) for k in range(1, self.periods + 1)]

        for key in set(current).union(*baseline):
            if _ignored(check, key):
                continue
            now = current.get(key, 0)
            hist = [b.get(key, 0) for b in baseline]
            kind = classify_volume(check, now, hist, complete=complete)
            if kind:
                mean, stdev = statistics.fmean(hist), statistics.pstdev(hist)
                res.findings.append(Finding(kind, self._key_dict(check, key), now, mean, stdev))

        res.findings.sort(key=lambda f: (VOLUME_ORDER[f.kind], -_deviation(f), -f.current))

    # -- threshold -------------------------------------------------------

    def _baseline_mean(
        self,
        check: CheckConfig,
        res: CheckResult,
        by: list[str],
        pipes: str,
        *,
        with_msg: bool,
    ) -> dict[Key, float]:
        """Mean count per window-sized slice of the baseline, in a single query.

        The baseline is the ``periods * period`` before the current window,
        so with a 1h window and 7 x 1d it is the mean per hour of those 7 days.
        """
        span = self.period * self.periods
        limit = check.limit * 4
        q = stats_query(self._tf(span, self.window), check.filter, by=by, pipes=pipes, limit=limit)
        totals = _group(self._q(res, q, limit), check, with_msg=with_msg)
        scale = self.window / span
        return {k: v * scale for k, v in totals.items()}

    def _threshold(self, check: CheckConfig, res: CheckResult) -> None:
        q = stats_query(
            self._tf(self.window),
            check.filter,
            by=check.by,
            pipes=check.pipes,
            limit=check.limit,
        )
        current = _group(self._q(res, q, check.limit), check)
        hits = {k: n for k, n in current.items() if n >= check.threshold and not _ignored(check, k)}
        if not hits:
            return
        base = self._baseline_mean(check, res, check.by, check.pipes, with_msg=False)
        res.findings.extend(
            Finding("over_threshold", self._key_dict(check, key), n, base.get(key, 0.0))
            for key, n in hits.items()
        )
        res.findings.sort(key=lambda f: -f.current)

    # -- patterns --------------------------------------------------------

    def _patterns(self, check: CheckConfig, res: CheckResult) -> None:
        pipes = f"{check.pipes} | collapse_nums".strip()
        by = [*check.by, "_msg"]
        q = stats_query(self._tf(self.window), check.filter, by=by, pipes=pipes, limit=check.limit)
        current = _group(self._q(res, q, check.limit), check, with_msg=True)
        base = self._baseline_mean(check, res, by, pipes, with_msg=True)

        for key, n in current.items():
            if _ignored(check, key):
                continue
            mean = base.get(key, 0.0)
            kind = ""
            if mean == 0:
                if n >= check.new_min_count:
                    kind = "new_pattern"
            elif n >= check.min_count and n >= check.spike_ratio * mean:
                kind = "pattern_spike"
            if kind:
                key_dict = self._key_dict(check, key[:-1])
                res.findings.append(Finding(kind, key_dict, n, mean, message=key[-1]))
        res.findings.sort(key=lambda f: (f.kind != "new_pattern", -f.current))
