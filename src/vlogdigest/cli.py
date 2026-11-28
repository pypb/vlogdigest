# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from . import __version__
from .checks import CheckResult, Runner
from .config import Config, ConfigError, load_config
from .llm import LLMError, assess
from .notify import dispatch
from .report import Digest, render_markdown, render_short, to_json
from .vlogs import VictoriaLogs

if TYPE_CHECKING:
    from .config import CheckConfig

log = logging.getLogger("vlogdigest")

EXIT_OK, EXIT_PARTIAL, EXIT_CONFIG = 0, 1, 2
# -v shows vlogdigest's progress, -vv adds every HTTP request and debug output.
LOG_LEVELS = (logging.WARNING, logging.INFO, logging.DEBUG)
DEBUG_VERBOSITY = len(LOG_LEVELS) - 1


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(f"vlogdigest: {text}\n")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vlogdigest",
        description="Daily digest of what changed in your VictoriaLogs logs.",
    )
    p.add_argument(
        "-c",
        "--config",
        default=os.environ.get("VLOGDIGEST_CONFIG", "config.yaml"),
        help="config file (default: $VLOGDIGEST_CONFIG or ./config.yaml)",
    )
    p.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="print the report instead of sending notifications",
    )
    p.add_argument("--no-llm", action="store_true", help="skip the LLM triage")
    p.add_argument(
        "--check",
        action="append",
        metavar="NAME",
        help="run only this check (repeatable)",
    )
    p.add_argument("--validate", action="store_true", help="only validate the config")
    p.add_argument("-v", "--verbose", action="count", default=0)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _select_checks(cfg: Config, names: list[str] | None) -> list[CheckConfig]:
    if not names:
        return cfg.checks
    unknown = set(names) - {c.name for c in cfg.checks}
    if unknown:
        msg = f"unknown checks: {', '.join(sorted(unknown))}"
        raise ConfigError(msg)
    return [c for c in cfg.checks if c.name in names]


def _run_checks(
    cfg: Config,
    checks: list[CheckConfig],
    end: datetime | None,
) -> list[CheckResult]:
    results = []
    with VictoriaLogs(cfg.victorialogs) as client:
        runner = Runner(cfg, client, end)
        for c in checks:
            r = runner.run(c)
            log.info(
                "check %s: %d findings in %d queries%s",
                c.name,
                len(r.findings),
                r.queries,
                f", error: {r.error}" if r.error else "",
            )
            results.append(r)
    return results


def _triage(digest: Digest) -> None:
    """Add the LLM's assessment, or the reason there is none."""
    try:
        digest.assessment = assess(
            digest.cfg,
            digest.results,
            window_label=digest.window_label,
        )
    except LLMError as e:
        digest.llm_error = str(e)
    except Exception as e:
        # The digest must go out without the LLM too.
        log.exception("llm triage crashed")
        digest.llm_error = f"{type(e).__name__}: {e}"


def _write_outputs(digest: Digest, full: str) -> bool:
    """Write the report files; return whether all of them were written."""
    ok = True
    out = digest.cfg.output
    for path, content in (
        (out.markdown, full),
        (out.json, json.dumps(to_json(digest), indent=2)),
    ):
        if not path:
            continue
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(content + "\n", encoding="utf-8")
        except OSError:
            log.exception("cannot write %s", path)
            ok = False
    return ok


def main(argv: list[str] | None = None) -> int:
    """Run the digest; return the process exit code."""
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=LOG_LEVELS[min(args.verbose, DEBUG_VERBOSITY)],
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    # httpx logs every request at INFO; show those only with -vv.
    http_level = logging.DEBUG if args.verbose >= DEBUG_VERBOSITY else logging.WARNING
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(http_level)

    try:
        cfg = load_config(args.config)
        checks = _select_checks(cfg, args.check)
    except ConfigError as e:
        _err(f"config error: {e}")
        return EXIT_CONFIG
    if args.validate:
        _out(f"{args.config}: ok, {len(cfg.checks)} checks")
        return EXIT_OK

    now = datetime.now().astimezone()
    end = cfg.window_end_at(now)
    if end is not None:
        log.info("window: %s", cfg.window_label(end))
    digest = Digest(cfg, _run_checks(cfg, checks, end), now, window_end=end)
    if cfg.llm.enabled and not args.no_llm and not digest.quiet:
        _triage(digest)

    full = render_markdown(digest)
    failed = bool(digest.errors or digest.llm_error)
    if args.dry_run:
        _out(full)
        _out(f"\n----- notification: {digest.title()} -----\n")
        _out(render_short(digest))
        return EXIT_PARTIAL if failed else EXIT_OK

    failed |= not _write_outputs(digest, full)
    if cfg.notify.any:
        failed |= bool(dispatch(cfg.notify, digest))
    else:
        _out(full)
    return EXIT_PARTIAL if failed else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
