# vlogdigest

Daily digest of what changed in VictoriaLogs logs: checks run LogsQL stats
queries for a window and a baseline, flag deviations in plain code, optionally
let an LLM (Ollama) triage them, and send the result by ntfy, e-mail or a
script.

## Layout

- `src/vlogdigest/checks.py`: the check types (volume, threshold, patterns,
  summary) and each finding's details (times, selector, link, samples)
- `config.py`: YAML config and validation; `vlogs.py`: the VictoriaLogs client
- `report.py`: Markdown, HTML, short (ntfy) and JSON output
- `llm.py`: the triage prompt and schema; `redact.py`: placeholders for IPs
  and e-mail addresses before anything goes to the model
- `notify.py`: ntfy, SMTP and script delivery; `cli.py`: the entry point
- `config.example.yaml` documents every option; keep it and `README.md` in step
  with the code

## Commands

- Install: `uv sync`
- Tests: `uv run pytest -q` (VictoriaLogs and Ollama are faked; see
  `tests/conftest.py`)
- Lint: `uv run ruff check .` and `uv run ruff format --check .` (every rule is
  on)
- Try a config without sending anything: `uv run vlogdigest -c config.yaml
  --dry-run --no-llm`

## Conventions

- Release: bump `__version__` in `src/vlogdigest/__init__.py` and the image in
  `deploy/kubernetes/cronjob.yaml` in a PR, then tag `vX.Y.Z` on the merge
  commit; CI publishes `ghcr.io/pypb/vlogdigest:X.Y.Z`.
- This repo is public. Keep real hostnames, domains, IPs and log lines out of
  code, tests and docs; use invented examples (web1, db1, 192.0.2.0/24) and
  real configs outside the repo.
