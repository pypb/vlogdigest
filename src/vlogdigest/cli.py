"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .checks import Runner
from .config import ConfigError, load_config
from .llm import LLMError, assess
from .notify import dispatch
from .report import Digest, render_markdown, render_short, to_json
from .vlogs import VictoriaLogs

log = logging.getLogger("vlogdigest")

EXIT_OK, EXIT_PARTIAL, EXIT_CONFIG = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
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
        "--check", action="append", metavar="NAME", help="run only this check (repeatable)"
    )
    p.add_argument("--validate", action="store_true", help="only validate the config")
    p.add_argument("-v", "--verbose", action="count", default=0)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    logging.basicConfig(
        level=(logging.WARNING, logging.INFO, logging.DEBUG)[min(args.verbose, 2)],
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"vlogdigest: config error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    if args.validate:
        print(f"{args.config}: ok, {len(cfg.checks)} checks")
        return EXIT_OK

    checks = cfg.checks
    if args.check:
        unknown = set(args.check) - {c.name for c in checks}
        if unknown:
            print(f"vlogdigest: unknown checks: {', '.join(sorted(unknown))}", file=sys.stderr)
            return EXIT_CONFIG
        checks = [c for c in checks if c.name in args.check]

    runner = Runner(cfg, VictoriaLogs(cfg.victorialogs))
    results = []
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

    digest = Digest(cfg, results, datetime.now().astimezone())
    if cfg.llm.enabled and not args.no_llm and not digest.quiet:
        try:
            digest.assessment = assess(cfg, results)
        except LLMError as e:
            digest.llm_error = str(e)
        except Exception as e:  # noqa: BLE001 - the digest must go out without the LLM too
            log.exception("llm triage crashed")
            digest.llm_error = f"{type(e).__name__}: {e}"

    full = render_markdown(digest)
    failed = bool(digest.errors or digest.llm_error)
    for path, content in (
        (cfg.output.markdown, full),
        (cfg.output.json, json.dumps(to_json(digest), indent=2)),
    ):
        if path and not args.dry_run:
            try:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_text(content + "\n")
            except OSError as e:
                log.error("cannot write %s: %s", path, e)
                failed = True
    if args.dry_run:
        print(full)
        print(f"\n----- notification: {digest.title()} -----\n")
        print(render_short(digest))
    elif cfg.notify.any:
        failed |= bool(dispatch(cfg.notify, digest))
    else:
        print(full)
    return EXIT_PARTIAL if failed else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
