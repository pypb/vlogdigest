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
from pathlib import Path
from typing import Any

import yaml

from .durations import parse_duration

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

CHECK_TYPES = ("volume", "threshold", "patterns")
SEVERITIES = ("info", "warning", "critical")


class ConfigError(Exception):
    pass


def _check_ca(section: str, ca_file: str) -> None:
    if ca_file and not Path(ca_file).is_file():
        raise ConfigError(f"{section}.ca_file: {ca_file} does not exist")


def _expand(value: Any, path: str) -> Any:
    if isinstance(value, str):

        def repl(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            raise ConfigError(f"{path}: environment variable {name} is not set")

        return _ENV_RE.sub(repl, value)
    if isinstance(value, dict):
        return {k: _expand(v, f"{path}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, f"{path}[{i}]") for i, v in enumerate(value)]
    return value


@dataclass
class VictoriaLogsConfig:
    url: str
    username: str = ""
    password: str = ""
    bearer_token: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 60.0
    ca_file: str = ""
    verify_tls: bool = True

    def __post_init__(self) -> None:
        _check_ca("victorialogs", self.ca_file)


@dataclass
class CheckConfig:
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
    # volume
    min_count: int = 0
    ratio: float = 3.0
    zscore: float = 3.0
    silent_min: float = 0.0
    # threshold
    threshold: int = 1
    # patterns
    new_min_count: int = 1
    spike_ratio: float = 5.0

    def __post_init__(self) -> None:
        for name in ("by", "normalize_fields", "ignore"):
            v = getattr(self, name)
            if isinstance(v, str):
                setattr(self, name, [v])
            elif not isinstance(v, list):
                raise ConfigError(f"check {self.name}: {name} must be a list")
        for name, minimum in (("ratio", 1), ("spike_ratio", 1)):
            if not isinstance(getattr(self, name), (int, float)) or getattr(self, name) <= minimum:
                raise ConfigError(f"check {self.name}: {name} must be a number above {minimum}")
        for name in ("limit", "max_findings", "threshold", "new_min_count"):
            if not isinstance(getattr(self, name), int) or getattr(self, name) < 1:
                raise ConfigError(f"check {self.name}: {name} must be a whole number >= 1")
        if self.type not in CHECK_TYPES:
            raise ConfigError(f"check {self.name}: type must be one of {CHECK_TYPES}")
        if self.severity not in SEVERITIES:
            raise ConfigError(f"check {self.name}: severity must be one of {SEVERITIES}")
        if self.pipes and not self.pipes.lstrip().startswith("|"):
            raise ConfigError(f"check {self.name}: pipes must start with '|'")
        if "n" in self.by or "_msg" in self.by:
            raise ConfigError(f"check {self.name}: 'n' and '_msg' cannot be by fields")
        extra = set(self.normalize_fields) - set(self.by)
        if extra:
            raise ConfigError(
                f"check {self.name}: normalize_fields not in by: {', '.join(sorted(extra))}"
            )
        try:
            self.ignore_re = [re.compile(p) for p in self.ignore]
        except re.error as e:
            raise ConfigError(f"check {self.name}: bad ignore regex: {e}") from e


@dataclass
class LLMConfig:
    enabled: bool = False
    url: str = "http://localhost:11434"
    model: str = ""
    fallback_models: list[str] = field(default_factory=list)
    timeout: float = 600.0
    num_ctx: int = 16384
    temperature: float = 0.2
    think: Any = None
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
        if self.enabled and not self.model:
            raise ConfigError("llm.model is required when llm.enabled is true")
        if self.api_key and self.username:
            raise ConfigError("llm: use either api_key or username/password, not both")
        _check_ca("llm", self.ca_file)


@dataclass
class NtfyConfig:
    url: str
    topic: str
    token: str = ""
    username: str = ""
    password: str = ""
    click: str = ""
    tags: list[str] = field(default_factory=lambda: ["mag"])
    title: str = "vlogdigest"
    ca_file: str = ""
    verify_tls: bool = True

    def __post_init__(self) -> None:
        _check_ca("notify.ntfy", self.ca_file)


EMAIL_SECURITY = ("starttls", "ssl", "none")


@dataclass
class EmailConfig:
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
        _check_ca("notify.email", self.ca_file)
        if isinstance(self.to, str):
            self.to = [self.to]
        if not self.to:
            raise ConfigError("notify.email.to needs at least one address")
        if self.security not in EMAIL_SECURITY:
            raise ConfigError(f"notify.email.security must be one of {EMAIL_SECURITY}")
        if not self.port:
            self.port = {"ssl": 465, "starttls": 587, "none": 25}[self.security]


@dataclass
class ScriptConfig:
    command: list[str]
    timeout: float = 60.0
    env: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.command, str):
            self.command = shlex.split(self.command)
        if not self.command:
            raise ConfigError("notify.script.command must not be empty")
        self.command = [str(c) for c in self.command]
        self.env = {str(k): str(v) for k, v in self.env.items()}


@dataclass
class NotifyConfig:
    ntfy: NtfyConfig | None = None
    email: EmailConfig | None = None
    script: ScriptConfig | None = None
    when_quiet: bool = True

    @property
    def any(self) -> bool:
        return bool(self.ntfy or self.email or self.script)


@dataclass
class OutputConfig:
    markdown: str = ""
    json: str = ""


@dataclass
class Config:
    victorialogs: VictoriaLogsConfig
    checks: list[CheckConfig]
    window: str = "24h"
    baseline_periods: int = 7
    baseline_period: str = "1d"
    llm: LLMConfig = field(default_factory=LLMConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    output: OutputConfig = field(default_factory=OutputConfig)

    @property
    def window_s(self) -> int:
        return parse_duration(self.window)

    @property
    def baseline_period_s(self) -> int:
        return parse_duration(self.baseline_period)


def _build(cls: type, data: Any, path: str) -> Any:
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping")
    known = set(cls.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"{path}: unknown keys: {', '.join(sorted(unknown))}")
    try:
        return cls(**data)
    except TypeError as e:
        raise ConfigError(f"{path}: {e}") from e


def parse_config(raw: dict[str, Any]) -> Config:
    raw = _expand(raw, "config")
    if not isinstance(raw, dict):
        raise ConfigError("config: expected a mapping")
    allowed = {"victorialogs", "checks", "window", "baseline", "llm", "notify", "output"}
    unknown = set(raw) - allowed
    if unknown:
        raise ConfigError(f"config: unknown keys: {', '.join(sorted(unknown))}")
    if "victorialogs" not in raw:
        raise ConfigError("config: victorialogs is required")

    checks_raw = raw.get("checks") or []
    if not isinstance(checks_raw, list):
        raise ConfigError("checks: expected a list")
    if not checks_raw:
        raise ConfigError("config: at least one check is required")
    checks = [_build(CheckConfig, c, f"checks[{i}]") for i, c in enumerate(checks_raw)]
    names = [c.name for c in checks]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise ConfigError(f"checks: duplicate names: {', '.join(sorted(dupes))}")

    baseline = raw.get("baseline") or {}
    if not isinstance(baseline, dict) or set(baseline) - {"periods", "period"}:
        raise ConfigError("baseline: expected a mapping with periods and period")
    try:
        periods = int(baseline.get("periods", 7))
    except (TypeError, ValueError) as e:
        raise ConfigError("baseline.periods must be a whole number") from e
    notify_raw = dict(raw.get("notify") or {})
    ntfy = notify_raw.pop("ntfy", None)
    email = notify_raw.pop("email", None)
    script = notify_raw.pop("script", None)
    notify = _build(NotifyConfig, notify_raw, "notify")
    if ntfy:
        notify.ntfy = _build(NtfyConfig, ntfy, "notify.ntfy")
    if email:
        if not isinstance(email, dict):
            raise ConfigError("notify.email: expected a mapping")
        email = dict(email)
        if "from" not in email:
            raise ConfigError("notify.email.from is required")
        email["sender"] = email.pop("from")
        notify.email = _build(EmailConfig, email, "notify.email")
    if script:
        if isinstance(script, (str, list)):
            script = {"command": script}
        notify.script = _build(ScriptConfig, script, "notify.script")

    cfg = Config(
        victorialogs=_build(VictoriaLogsConfig, raw["victorialogs"], "victorialogs"),
        checks=checks,
        window=str(raw.get("window", "24h")),
        baseline_periods=periods,
        baseline_period=str(baseline.get("period", "1d")),
        llm=_build(LLMConfig, raw.get("llm") or {}, "llm"),
        notify=notify,
        output=_build(OutputConfig, raw.get("output") or {}, "output"),
    )
    try:
        window_s, period_s = cfg.window_s, cfg.baseline_period_s
    except ValueError as e:
        raise ConfigError(str(e)) from e
    if cfg.baseline_periods < 1:
        raise ConfigError("baseline.periods must be at least 1")
    if window_s > period_s:
        raise ConfigError("window must not be longer than baseline.period")
    return cfg


def load_config(path: str | Path) -> Config:
    try:
        text = Path(path).read_text()
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: {e}") from e
    return parse_config(raw or {})
