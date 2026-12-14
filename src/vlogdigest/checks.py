# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""The check types.

volume     Log lines per group (e.g. per host) in the window, compared with
           the same window in each of the previous baseline periods. Flags
           spikes, drops, groups that went silent and new groups.
threshold  Lines matching a filter per group; flags groups at or above a
           fixed count (failed logins, OOM kills, ...).
patterns   Lines matching a filter, grouped by message pattern (numbers and
           ids collapsed). Flags patterns not seen in the baseline and
           patterns that are much more frequent than usual.
summary    Lines matching a filter per group, all of them listed as rows
           (e.g. successful logins per user and source). Flags nothing;
           rows not seen in the baseline are marked new.

Each finding and row also gets the LogsQL that selects its lines, a link to
them in the VictoriaLogs web UI, the times of its first and last line and,
for threshold and patterns checks, a few example lines.
"""

from __future__ import annotations

import json
import logging
import math
import re
import statistics
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import quote as url_quote
from urllib.parse import urlencode

from .durations import format_duration
from .normalize import normalize
from .vlogs import stats_query, time_filter

if TYPE_CHECKING:
    from .config import CheckConfig, Config

log = logging.getLogger(__name__)

type Key = tuple[str, ...]

VOLUME_ORDER = {"silent": 0, "new_group": 1, "spike": 2, "drop": 3}
# The first and last time of each group, next to its count.
TIME_STATS = "min(_time) first, max(_time) last"
# Field the patterns check's selector puts the collapsed message in.
PATTERN_FIELD = "pattern"
# A link filters on at most this many raw values of one field; past that,
# the field is left out of the link and it shows more than the group.
MAX_RAW_VALUES = 50
SAMPLE_MSG_LEN = 1000
_PLAIN_FIELD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_FRACTION_RE = re.compile(r"(\.\d{6})\d+")


def parse_time(value: str) -> datetime | None:
    """Parse a VictoriaLogs ``_time`` (RFC 3339, up to nanoseconds); None if invalid."""
    try:
        return datetime.fromisoformat(_FRACTION_RE.sub(r"\1", value.replace("Z", "+00:00")))
    except ValueError:
        return None


def quote(value: str) -> str:
    """Return ``value`` as a LogsQL quoted string."""
    return json.dumps(value, ensure_ascii=False)


def field_name(name: str) -> str:
    """Return a field name for LogsQL, quoted unless it is plain."""
    return name if _PLAIN_FIELD_RE.match(name) else quote(name)


def field_filter(name: str, values: set[str]) -> str:
    """Return an exact-match filter for one or more values (``""`` matches missing)."""
    if len(values) == 1:
        return f"{field_name(name)}:={quote(next(iter(values)))}"
    return f"{field_name(name)}:in({', '.join(quote(v) for v in sorted(values))})"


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
    # When the group's first and last line in the window were logged.
    first: datetime | None = None
    last: datetime | None = None
    # A few of its lines, oldest first: {"_time": ..., "_msg": ...}.
    samples: list[dict[str, str]] = field(default_factory=list)
    # LogsQL (without a time filter) that selects the group's lines, and a
    # link to them in the VictoriaLogs web UI.
    selector: str = ""
    link: str = ""

    @property
    def is_new(self) -> bool:
        """Whether the group has no lines in the baseline."""
        return self.baseline_mean == 0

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
        if self.first:
            d["first"] = self.first.isoformat()
        if self.last:
            d["last"] = self.last.isoformat()
        if self.samples:
            d["samples"] = self.samples
        if self.link:
            d["link"] = self.link
        return d


@dataclass
class CheckResult:
    """The outcome of one check."""

    check: CheckConfig
    findings: list[Finding] = field(default_factory=list)
    # The rows of a summary check: listed, not flagged.
    rows: list[Finding] = field(default_factory=list)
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

    @property
    def shown_rows(self) -> list[Finding]:
        """The summary rows to show, at most ``max_findings``."""
        return self.rows[: self.check.max_findings]

    @property
    def hidden_rows(self) -> int:
        """How many summary rows are not shown."""
        return max(0, len(self.rows) - self.check.max_findings)


@dataclass
class Group:
    """One (normalized) group of stats rows."""

    n: int = 0
    first: datetime | None = None
    last: datetime | None = None
    # The raw values behind each part of the key, before normalizing.
    raw: list[set[str]] = field(default_factory=list)

    def add(self, row: dict[str, Any], raw: list[str]) -> None:
        """Add one stats row with the raw values of its key."""
        self.n += int(row.get("n", 0))
        first, last = parse_time(str(row.get("first", ""))), parse_time(str(row.get("last", "")))
        if first and (self.first is None or first < self.first):
            self.first = first
        if last and (self.last is None or last > self.last):
            self.last = last
        if not self.raw:
            self.raw = [set() for _ in raw]
        for values, v in zip(self.raw, raw, strict=True):
            values.add(v)


def _group_details(
    rows: list[dict[str, Any]],
    check: CheckConfig,
    *,
    with_msg: bool = False,
) -> dict[Key, Group]:
    """Merge the stats rows per (normalized) key."""
    out: dict[Key, Group] = {}
    for row in rows:
        raw = [str(row.get(f, "")) for f in check.by]
        parts = [
            normalize(v) if f in check.normalize_fields else v
            for f, v in zip(check.by, raw, strict=True)
        ]
        if with_msg:
            raw.append(str(row.get("_msg", "")))
            parts.append(normalize(raw[-1]))
        out.setdefault(tuple(parts), Group()).add(row, raw)
    return out


def _group(
    rows: list[dict[str, Any]],
    check: CheckConfig,
    *,
    with_msg: bool = False,
) -> dict[Key, int]:
    """Sum the ``n`` column per (normalized) key."""
    return {k: g.n for k, g in _group_details(rows, check, with_msg=with_msg).items()}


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
        self.ui_url = cfg.victorialogs.ui_url.rstrip("/")
        # Links need a fixed end, also when the window ends now.
        self.link_end = (end or datetime.now(UTC)).astimezone(UTC)

    def run(self, check: CheckConfig) -> CheckResult:
        """Run one check; errors end up in the result, they are not raised."""
        res = CheckResult(check)
        try:
            fn = {
                "volume": self._volume,
                "threshold": self._threshold,
                "patterns": self._patterns,
                "summary": self._summary,
            }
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

    # -- details: selector, link and samples ------------------------------

    @staticmethod
    def selector(check: CheckConfig, key: Key, group: Group | None, *, with_msg: bool) -> str:
        """Return the LogsQL, without a time filter, that selects one group's lines.

        It filters on the raw values behind the group's key, so a group of
        normalized values (or a message pattern) selects all of its lines.
        """
        q = f"({check.filter.strip() or '*'})"
        if check.pipes:
            q += f" {check.pipes.strip()}"
        names = list(check.by)
        if with_msg:
            q += f" | copy _msg as {PATTERN_FIELD} | collapse_nums at {PATTERN_FIELD}"
            names.append(PATTERN_FIELD)
        filters = []
        for i, name in enumerate(names):
            values = group.raw[i] if group and group.raw else {key[i]}
            if len(values) > MAX_RAW_VALUES:
                continue
            filters.append(field_filter(name, values))
        if filters:
            q += " | filter " + " ".join(filters)
        return q

    def link(self, selector: str, range_s: int) -> str:
        """Return a link to the VictoriaLogs web UI showing ``selector`` over a range.

        The range ends where the window ends. Empty without ``ui_url``.
        """
        if not self.ui_url:
            return ""
        params = {
            "query": selector,
            "g0.range_input": format_duration(range_s),
            "g0.end_input": f"{self.link_end:%Y-%m-%dT%H:%M:%SZ}",
            "g0.relative_time": "none",
        }
        return f"{self.ui_url}/#/?{urlencode(params, quote_via=url_quote)}"

    def _details(
        self,
        check: CheckConfig,
        res: CheckResult,
        items: list[tuple[Finding, Key, Group | None]],
        *,
        with_msg: bool = False,
        range_s: int = 0,
    ) -> None:
        """Add the selector, link and samples to the findings that are shown."""
        for f, key, group in items[: check.max_findings]:
            f.selector = self.selector(check, key, group, with_msg=with_msg)
            f.link = self.link(f.selector, range_s or self.window)
            if check.sample_count and f.current:
                self._samples(check, res, f)

    def _samples(self, check: CheckConfig, res: CheckResult, f: Finding) -> None:
        """Fetch the group's earliest line and its latest ones.

        The earliest shows how it started; the latest, how it is going.
        """
        n = check.sample_count
        base = f"{self._tf(self.window)} {f.selector}"
        fields = "| fields _time, _msg"
        try:
            rows = self._q(res, f"{base} | sort by (_time desc) | limit {n} {fields}")
            if n > 1 and f.current > n:
                first = self._q(res, f"{base} | sort by (_time) | limit 1 {fields}")
                rows = rows[: n - 1] + first
        except Exception as e:
            # Examples are a nice-to-have: the finding stands without them.
            log.warning("check %s: cannot fetch example lines", check.name, exc_info=True)
            msg = f"cannot fetch example lines: {type(e).__name__}"
            if msg not in res.warnings:
                res.warnings.append(msg)
            return
        f.samples = [
            {
                "_time": str(r.get("_time", "")),
                "_msg": str(r.get("_msg", "")).rstrip()[:SAMPLE_MSG_LEN],
            }
            for r in reversed(rows)
        ]

    # -- volume ----------------------------------------------------------

    def _volume(self, check: CheckConfig, res: CheckResult) -> None:
        def counts(offset: int) -> dict[Key, Group]:
            q = stats_query(
                self._tf(self.window, offset),
                check.filter,
                by=check.by,
                pipes=check.pipes,
                limit=check.limit,
            )
            return _group_details(self._q(res, q, check.limit), check)

        current = counts(0)
        complete = not res.warnings
        baseline = [counts(k * self.period) for k in range(1, self.periods + 1)]

        items: list[tuple[Finding, Key, Group | None]] = []
        for key in set(current).union(*baseline):
            if _ignored(check, key):
                continue
            now = current[key].n if key in current else 0
            hist = [b[key].n if key in b else 0 for b in baseline]
            kind = classify_volume(check, now, hist, complete=complete)
            if kind:
                mean, stdev = statistics.fmean(hist), statistics.pstdev(hist)
                f = Finding(kind, self._key_dict(check, key), now, mean, stdev)
                group = current.get(key) or next(b[key] for b in baseline if key in b)
                items.append((f, key, group))

        items.sort(key=lambda it: (VOLUME_ORDER[it[0].kind], -_deviation(it[0]), -it[0].current))
        res.findings = [f for f, _, _ in items]
        # Show the period before the window too, to compare with.
        self._details(check, res, items, range_s=self.window + self.period)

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
        A ``value`` other than a line count does not add up like that (the
        distinct ports of a week are not 7 times those of a day): then it is
        the mean of the same window in each baseline period, one query each.
        """
        if not check.counts_lines:
            sums: dict[Key, float] = {}
            for k in range(1, self.periods + 1):
                q = stats_query(
                    self._tf(self.window, k * self.period),
                    check.filter,
                    by=by,
                    pipes=pipes,
                    limit=check.limit,
                    value=check.value,
                )
                rows = self._q(res, q, check.limit)
                for key, n in _group(rows, check, with_msg=with_msg).items():
                    sums[key] = sums.get(key, 0.0) + n
            return {key: v / self.periods for key, v in sums.items()}
        span = self.period * self.periods
        limit = check.limit * 4
        q = stats_query(self._tf(span, self.window), check.filter, by=by, pipes=pipes, limit=limit)
        totals = _group(self._q(res, q, limit), check, with_msg=with_msg)
        scale = self.window / span
        return {k: v * scale for k, v in totals.items()}

    def _current(
        self,
        check: CheckConfig,
        res: CheckResult,
        by: list[str],
        pipes: str,
        *,
        with_msg: bool = False,
    ) -> dict[Key, Group]:
        """Count, first and last time per group in the window."""
        q = stats_query(
            self._tf(self.window),
            check.filter,
            by=by,
            pipes=pipes,
            limit=check.limit,
            extra=TIME_STATS,
            value=check.value,
        )
        return _group_details(self._q(res, q, check.limit), check, with_msg=with_msg)

    def _threshold(self, check: CheckConfig, res: CheckResult) -> None:
        current = self._current(check, res, check.by, check.pipes)
        hits = {
            k: g for k, g in current.items() if g.n >= check.threshold and not _ignored(check, k)
        }
        if not hits:
            return
        base = self._baseline_mean(check, res, check.by, check.pipes, with_msg=False)
        items: list[tuple[Finding, Key, Group | None]] = [
            (
                Finding(
                    "over_threshold",
                    self._key_dict(check, key),
                    g.n,
                    base.get(key, 0.0),
                    first=g.first,
                    last=g.last,
                ),
                key,
                g,
            )
            for key, g in hits.items()
        ]
        items.sort(key=lambda it: -it[0].current)
        res.findings = [f for f, _, _ in items]
        self._details(check, res, items)

    # -- summary ---------------------------------------------------------

    def _summary(self, check: CheckConfig, res: CheckResult) -> None:
        current = self._current(check, res, check.by, check.pipes)
        current = {k: g for k, g in current.items() if not _ignored(check, k)}
        if not current:
            return
        base = self._baseline_mean(check, res, check.by, check.pipes, with_msg=False)
        items: list[tuple[Finding, Key, Group | None]] = [
            (
                Finding(
                    "row",
                    self._key_dict(check, key),
                    g.n,
                    base.get(key, 0.0),
                    first=g.first,
                    last=g.last,
                ),
                key,
                g,
            )
            for key, g in current.items()
        ]
        # New rows first: those are the ones to look at.
        items.sort(key=lambda it: (not it[0].is_new, -it[0].current, list(it[1])))
        res.rows = [f for f, _, _ in items]
        self._details(check, res, items)

    # -- patterns --------------------------------------------------------

    def _patterns(self, check: CheckConfig, res: CheckResult) -> None:
        pipes = f"{check.pipes} | collapse_nums".strip()
        by = [*check.by, "_msg"]
        current = self._current(check, res, by, pipes, with_msg=True)
        base = self._baseline_mean(check, res, by, pipes, with_msg=True)

        items: list[tuple[Finding, Key, Group | None]] = []
        for key, g in current.items():
            if _ignored(check, key):
                continue
            n, mean = g.n, base.get(key, 0.0)
            kind = ""
            if mean == 0:
                if n >= check.new_min_count:
                    kind = "new_pattern"
            elif n >= check.min_count and n >= check.spike_ratio * mean:
                kind = "pattern_spike"
            if kind:
                key_dict = self._key_dict(check, key[:-1])
                f = Finding(kind, key_dict, n, mean, message=key[-1], first=g.first, last=g.last)
                items.append((f, key, g))
        items.sort(key=lambda it: (it[0].kind != "new_pattern", -it[0].current))
        res.findings = [f for f, _, _ in items]
        self._details(check, res, items, with_msg=True)
