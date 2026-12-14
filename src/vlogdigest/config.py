# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Load and validate the YAML config.

String values may reference environment variables as ``${NAME}`` or
``${NAME:-default}``, so secrets can come from the environment instead of
the file.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import NoReturn
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .durations import parse_duration

type JSON = dict[str, JSON] | list[JSON] | str | int | float | bool | None

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

CHECK_TYPES = ("volume", "threshold", "patterns", "summary")
SEVERITIES = ("info", "warning", "critical")
EMAIL_SECURITY = ("starttls", "ssl", "none")
DEFAULT_SMTP_PORT = {"ssl": 465, "starttls": 587, "none": 25}
TOP_LEVEL_KEYS = {
    "victorialogs",
    "checks",
    "window",
    "window_end",
    "timezone",
    "baseline",
    "llm",
    "notify",
    "output",
}
WINDOW_ENDS = ("now", "midnight")
DEFAULT_SAMPLES = 2
MAX_SAMPLES = 20
# A stats function and its arguments: count_uniq(dst_port), max(duration).
VALUE_RE = re.compile(r"[a-z_]+\([^|]*\)")


class ConfigError(Exception):
    """The config file is missing, unreadable or invalid."""


def _fail(msg: str) -> NoReturn:
    raise ConfigError(msg)


def _check_ca(section: str, ca_file: str) -> None:
    if ca_file and not Path(ca_file).is_file():
        _fail(f"{section}.ca_file: {ca_file} does not exist")


def _expand(value: JSON, path: str) -> JSON:
    """Replace ``${NAME}`` and ``${NAME:-default}`` in every string."""
    if isinstance(value, str):

        def repl(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            _fail(f"{path}: environment variable {name} is not set")

        return _ENV_RE.sub(repl, value)
    if isinstance(value, dict):
        return {k: _expand(v, f"{path}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, f"{path}[{i}]") for i, v in enumerate(value)]
    return value


@dataclass
class VictoriaLogsConfig:
    """Where and how to query VictoriaLogs."""

    url: str
    username: str = ""
    password: str = ""
    bearer_token: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 60.0
    ca_file: str = ""
    verify_tls: bool = True
    # The web UI (vmui), e.g. https://victorialogs.example.com/select/vmui,
    # for links to each finding's lines. Empty: no links.
    ui_url: str = ""

    def __post_init__(self) -> None:
        """Validate the CA file and the UI URL."""
        _check_ca("victorialogs", self.ca_file)
        if self.ui_url and not self.ui_url.startswith(("http://", "https://")):
            _fail("victorialogs.ui_url must start with http:// or https://")


@dataclass
class CheckConfig:
    """One check; see the example config for what each field does."""

    name: str
    type: str
    filter: str = "*"
    pipes: str = ""
    by: list[str] = field(default_factory=list)
    # by fields whose values are normalized like messages, so that e.g.
    # unit=session-12.scope and session-345.scope count as one group.
    normalize_fields: list[str] = field(default_factory=list)
    description: str = ""
    severity: str = "warning"
    ignore: list[str] = field(default_factory=list)
    max_findings: int = 20
    limit: int = 5000
    # Example lines per finding; default 3 for threshold and patterns checks,
    # 0 for volume and summary checks.
    samples: int | None = None
    # volume
    min_count: int = 0
    ratio: float = 3.0
    zscore: float = 3.0
    silent_min: float = 0.0
    # threshold and summary: what to count per group, a LogsQL stats
    # function such as count_uniq(dst_port); the default counts lines.
    value: str = "count()"
    # threshold
    threshold: int = 1
    # patterns
    new_min_count: int = 1
    spike_ratio: float = 5.0
    ignore_re: list[re.Pattern[str]] = field(init=False, repr=False)

    @property
    def counts_lines(self) -> bool:
        """Whether the check counts log lines (the default value)."""
        return self.value.replace(" ", "") == "count()"

    @property
    def sample_count(self) -> int:
        """How many example lines to show per finding."""
        if self.samples is not None:
            return self.samples
        return DEFAULT_SAMPLES if self.type in ("threshold", "patterns") else 0

    def __post_init__(self) -> None:
        """Coerce and validate the fields."""
        self._coerce_lists()
        self._check_numbers()
        self._check_choices()
        try:
            self.ignore_re = [re.compile(p) for p in self.ignore]
        except re.error as e:
            msg = f"check {self.name}: bad ignore regex: {e}"
            raise ConfigError(msg) from e

    def _coerce_lists(self) -> None:
        for name in ("by", "normalize_fields", "ignore"):
            v = getattr(self, name)
            if isinstance(v, str):
                setattr(self, name, [v])
            elif not isinstance(v, list):
                _fail(f"check {self.name}: {name} must be a list")

    def _check_numbers(self) -> None:
        for name in ("ratio", "spike_ratio"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int | float) or v <= 1:
                _fail(f"check {self.name}: {name} must be a number above 1")
        for name in ("limit", "max_findings", "threshold", "new_min_count"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                _fail(f"check {self.name}: {name} must be a whole number >= 1")
        v = self.samples
        if v is not None and (
            isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= MAX_SAMPLES
        ):
            _fail(f"check {self.name}: samples must be a whole number from 0 to {MAX_SAMPLES}")

    def _check_choices(self) -> None:
        if self.type not in CHECK_TYPES:
            _fail(f"check {self.name}: type must be one of {CHECK_TYPES}")
        if self.severity not in SEVERITIES:
            _fail(f"check {self.name}: severity must be one of {SEVERITIES}")
        if self.pipes and not self.pipes.lstrip().startswith("|"):
            _fail(f"check {self.name}: pipes must start with '|'")
        if not VALUE_RE.fullmatch(self.value.strip()):
            _fail(f"check {self.name}: value must be a LogsQL stats function, e.g. count_uniq(x)")
        if not self.counts_lines and self.type not in ("threshold", "summary"):
            _fail(f"check {self.name}: value is only for threshold and summary checks")
        if "n" in self.by or "_msg" in self.by:
            _fail(f"check {self.name}: 'n' and '_msg' cannot be by fields")
        extra = set(self.normalize_fields) - set(self.by)
        if extra:
            _fail(f"check {self.name}: normalize_fields not in by: {', '.join(sorted(extra))}")


@dataclass
class LLMConfig:
    """The optional triage by a model served by Ollama."""

    enabled: bool = False
    url: str = "http://localhost:11434"
    model: str = ""
    fallback_models: list[str] = field(default_factory=list)
    timeout: float = 600.0
    num_ctx: int = 16384
    # Room kept in num_ctx for the answer, thinking included; the input is
    # trimmed to fit the rest.
    answer_tokens: int = 4096
    temperature: float = 0.2
    think: bool | str | None = None
    keep_alive: str | None = None
    redact: bool = True
    redact_patterns: list[str] = field(default_factory=list)
    context: str = ""
    # Ollama has no auth of its own; these are for a proxy in front of it,
    # or the Ollama cloud API (api_key, sent as a bearer token).
    api_key: str = ""
    username: str = ""
    password: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    ca_file: str = ""
    verify_tls: bool = True

    def __post_init__(self) -> None:
        """Validate the combination of options."""
        if self.enabled and not self.model:
            _fail("llm.model is required when llm.enabled is true")
        if self.api_key and self.username:
            _fail("llm: use either api_key or username/password, not both")
        if not 0 < self.answer_tokens < self.num_ctx:
            _fail("llm.answer_tokens must be positive and less than llm.num_ctx")
        _check_ca("llm", self.ca_file)


@dataclass
class NtfyConfig:
    """Push notifications through ntfy."""

    url: str
    topic: str
    token: str = ""
    username: str = ""
    password: str = ""
    click: str = ""
    tags: list[str] = field(default_factory=lambda: ["mag"])
    title: str = "vlogdigest"
    timeout: float = 30.0
    ca_file: str = ""
    verify_tls: bool = True

    def __post_init__(self) -> None:
        """Validate the CA file."""
        _check_ca("notify.ntfy", self.ca_file)


@dataclass
class EmailConfig:
    """E-mail over SMTP."""

    host: str
    to: list[str]
    sender: str  # "from" in the YAML
    port: int = 0  # default: 465 for ssl, else 587 (25 for none)
    security: str = "starttls"
    username: str = ""
    password: str = ""
    subject: str = "vlogdigest"
    timeout: float = 30.0
    ca_file: str = ""
    verify_tls: bool = True

    def __post_init__(self) -> None:
        """Coerce ``to`` to a list and fill in the default port."""
        _check_ca("notify.email", self.ca_file)
        if isinstance(self.to, str):
            self.to = [self.to]
        if not self.to:
            _fail("notify.email.to needs at least one address")
        if self.security not in EMAIL_SECURITY:
            _fail(f"notify.email.security must be one of {EMAIL_SECURITY}")
        if not self.port:
            self.port = DEFAULT_SMTP_PORT[self.security]


@dataclass
class ScriptConfig:
    """A command that gets the digest as JSON on stdin."""

    command: list[str]
    timeout: float = 60.0
    env: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Split a string command and stringify the environment."""
        if isinstance(self.command, str):
            self.command = shlex.split(self.command)
        if not self.command:
            _fail("notify.script.command must not be empty")
        self.command = [str(c) for c in self.command]
        self.env = {str(k): str(v) for k, v in self.env.items()}


@dataclass
class NotifyConfig:
    """All notification channels; each one is optional."""

    ntfy: NtfyConfig | None = None
    email: EmailConfig | None = None
    script: ScriptConfig | None = None
    when_quiet: bool = True

    @property
    def any(self) -> bool:
        """Whether any channel is configured."""
        return bool(self.ntfy or self.email or self.script)


@dataclass
class OutputConfig:
    """Optional files for the full report."""

    markdown: str = ""
    json: str = ""


@dataclass
class Config:
    """The whole config."""

    victorialogs: VictoriaLogsConfig
    checks: list[CheckConfig]
    window: str = "24h"
    # "now", or "midnight": the window ends at the last midnight in timezone,
    # e.g. window 1d run any time today covers all of yesterday.
    window_end: str = "now"
    # IANA name like Europe/Stockholm; empty means the system's local time.
    timezone: str = ""
    baseline_periods: int = 7
    baseline_period: str = "1d"
    llm: LLMConfig = field(default_factory=LLMConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    output: OutputConfig = field(default_factory=OutputConfig)

    @property
    def window_s(self) -> int:
        """The window in seconds."""
        return parse_duration(self.window)

    @property
    def baseline_period_s(self) -> int:
        """One baseline period in seconds."""
        return parse_duration(self.baseline_period)

    @property
    def tz(self) -> ZoneInfo | None:
        """The configured time zone, or None for the system's local time."""
        return ZoneInfo(self.timezone) if self.timezone else None

    def window_end_at(self, now: datetime) -> datetime | None:
        """Return where the window ends: None for now, else the last midnight."""
        if self.window_end == "now":
            return None
        local = now.astimezone(self.tz)
        return local.replace(hour=0, minute=0, second=0, microsecond=0)

    def window_label(self, end: datetime | None) -> str:
        """Describe the window: ``the last 24h``, or its start and end times."""
        if end is None:
            return f"the last {self.window}"
        start = end - timedelta(seconds=self.window_s)
        return f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M %Z}".rstrip()


def _build[T](cls: type[T], data: JSON, path: str) -> T:
    if not isinstance(data, dict):
        _fail(f"{path}: expected a mapping")
    unknown = set(data) - set(cls.__dataclass_fields__)
    if unknown:
        _fail(f"{path}: unknown keys: {', '.join(sorted(unknown))}")
    try:
        return cls(**data)
    except TypeError as e:
        msg = f"{path}: {e}"
        raise ConfigError(msg) from e


def _parse_checks(raw: JSON) -> list[CheckConfig]:
    if not isinstance(raw, list):
        _fail("checks: expected a list")
    if not raw:
        _fail("config: at least one check is required")
    checks = [_build(CheckConfig, c, f"checks[{i}]") for i, c in enumerate(raw)]
    names = [c.name for c in checks]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        _fail(f"checks: duplicate names: {', '.join(sorted(dupes))}")
    return checks


def _parse_baseline(raw: JSON) -> tuple[int, str]:
    if not isinstance(raw, dict) or set(raw) - {"periods", "period"}:
        _fail("baseline: expected a mapping with periods and period")
    try:
        periods = int(raw.get("periods", 7))
    except (TypeError, ValueError) as e:
        msg = "baseline.periods must be a whole number"
        raise ConfigError(msg) from e
    if periods < 1:
        _fail("baseline.periods must be at least 1")
    return periods, str(raw.get("period", "1d"))


def _parse_notify(raw: JSON) -> NotifyConfig:
    if not isinstance(raw, dict):
        _fail("notify: expected a mapping")
    rest = dict(raw)
    ntfy = rest.pop("ntfy", None)
    email = rest.pop("email", None)
    script = rest.pop("script", None)
    notify = _build(NotifyConfig, rest, "notify")
    if ntfy:
        notify.ntfy = _build(NtfyConfig, ntfy, "notify.ntfy")
    if email:
        if not isinstance(email, dict):
            _fail("notify.email: expected a mapping")
        if "from" not in email:
            _fail("notify.email.from is required")
        email = {k: v for k, v in email.items() if k != "from"} | {"sender": email["from"]}
        notify.email = _build(EmailConfig, email, "notify.email")
    if script:
        if isinstance(script, str | list):
            script = {"command": script}
        notify.script = _build(ScriptConfig, script, "notify.script")
    return notify


def parse_config(raw: JSON) -> Config:
    """Validate a parsed YAML document and return the config."""
    raw = _expand(raw, "config")
    if not isinstance(raw, dict):
        _fail("config: expected a mapping")
    unknown = set(raw) - TOP_LEVEL_KEYS
    if unknown:
        _fail(f"config: unknown keys: {', '.join(sorted(unknown))}")
    if "victorialogs" not in raw:
        _fail("config: victorialogs is required")

    periods, period = _parse_baseline(raw.get("baseline") or {})
    cfg = Config(
        victorialogs=_build(VictoriaLogsConfig, raw["victorialogs"], "victorialogs"),
        checks=_parse_checks(raw.get("checks") or []),
        window=str(raw.get("window", "24h")),
        window_end=str(raw.get("window_end", "now")),
        timezone=str(raw.get("timezone", "")),
        baseline_periods=periods,
        baseline_period=period,
        llm=_build(LLMConfig, raw.get("llm") or {}, "llm"),
        notify=_parse_notify(raw.get("notify") or {}),
        output=_build(OutputConfig, raw.get("output") or {}, "output"),
    )
    try:
        window_s, period_s = cfg.window_s, cfg.baseline_period_s
    except ValueError as e:
        raise ConfigError(str(e)) from e
    if window_s > period_s:
        _fail("window must not be longer than baseline.period")
    if cfg.window_end not in WINDOW_ENDS:
        _fail(f"window_end must be one of {WINDOW_ENDS}")
    try:
        _ = cfg.tz
    except (ZoneInfoNotFoundError, ValueError) as e:
        msg = f"timezone: unknown time zone {cfg.timezone!r}"
        raise ConfigError(msg) from e
    return cfg


def load_config(path: str | Path) -> Config:
    """Read, parse and validate the config file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        msg = f"cannot read {path}: {e}"
        raise ConfigError(msg) from e
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as e:
        msg = f"{path}: {e}"
        raise ConfigError(msg) from e
    return parse_config(raw or {})
