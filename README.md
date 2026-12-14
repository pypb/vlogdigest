# vlogdigest

A daily digest of what changed in your [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/)
logs: hosts or services that went quiet, log volume spikes, error messages
you have never seen before, failed logins, crash loops. Optionally triaged
by an LLM running in [Ollama](https://ollama.com), and sent to
[ntfy](https://ntfy.sh), by e-mail or to a script of your own.

It is meant for homelabs and small setups where nobody watches dashboards,
and alert rules only catch what you thought of in advance.

An example digest, as it arrives on your phone (made-up hosts and numbers):

```
vlogdigest: 6 findings (high)

The backup server stopped logging overnight, which most likely means the
nightly job did not run. A burst of failed SSH logins against the public
web server is worth a look; the rest is routine.

- 🔴 backup1 went silent: no log lines in 24 h, usually ~1 900 a day.
  → Check that backup1 is up and that last night's backup job ran.
- 🟠 Failed SSH logins on web1: 412 attempts, usually ~3 a day.
  → Look at the source addresses and check that password logins are off.
- 🟡 New error on app2: "connection pool exhausted (max <N>)".
  → Check the app's database connection limits.

**volume-by-host**
- `hostname=backup1` silent: no lines, usually 1 900
**ssh-auth-failures**
- `hostname=web1 unit=ssh.service`: 412 (usually 3.1)
...
```

The part above the check names is written by the LLM; the lists below it
are computed by vlogdigest itself and are there with or without an LLM.

## How it works

1. Each **check** runs a few LogsQL `stats` queries: one for the window
   (default the last 24 h) and one or more for the baseline (the same window
   on each of the previous 7 days). With `window_end: midnight` the window
   is instead the calendar day before the run, in your `timezone`.
2. The deviations are computed in plain code. No LLM is involved, so this
   part is deterministic and cheap:
   - **volume**: lines per group (host, app, ...). Flags *spikes* and *drops*
     (both a ratio and a z-score must be exceeded, so noisy groups don't
     trigger), groups that went *silent*, and *new* groups.
   - **threshold**: lines matching a filter per group, flagged at a fixed
     count. Good for failed logins, OOM kills and crash loops.
   - **patterns**: matching lines (e.g. error level) grouped by message,
     with numbers, hex ids and UUIDs collapsed. Flags *new patterns* that
     are not in the baseline, and patterns far more frequent than usual.
   - **summary**: matching lines per group, all listed instead of
     flagged, with rows not seen in the baseline marked *new*. Good for
     successful logins per user and source.
3. Each finding (and summary row) gets the times of its first and last
   line, and with `victorialogs.ui_url` set, a link that opens exactly its
   lines in the VictoriaLogs web UI. Threshold and patterns findings also
   show a few example lines: the earliest and the latest.
4. Optionally, the findings (a few KB of JSON, with at most two short
   example lines each) go to an LLM through Ollama's `/api/chat` with a
   JSON schema. It groups related findings, ranks them, filters noise and
   suggests next steps.
5. The result goes to every configured channel (ntfy, e-mail, a script),
   and optionally to Markdown and JSON files. If the LLM fails, the digest
   is sent without its assessment. With
   `when_quiet: true` (the default) you also get an "all quiet" message,
   so silence means vlogdigest itself did not run.

A typical run makes 20–30 queries and takes about a second, plus 10–90 s
for the LLM.

## Install

With [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/pypb/vlogdigest
# or run it without installing
uvx --from git+https://github.com/pypb/vlogdigest vlogdigest --version
# or the container image
docker run --rm -v $PWD/config.yaml:/config/config.yaml:ro ghcr.io/pypb/vlogdigest --dry-run
```

Requires Python 3.13 or 3.14 and a VictoriaLogs release that has the
[`collapse_nums`](https://docs.victoriametrics.com/victorialogs/logsql/#collapse_nums-pipe) pipe.

## Usage

```sh
cp config.example.yaml config.yaml   # and edit
vlogdigest --validate                # check the config
vlogdigest --dry-run -v              # print the report, send nothing
vlogdigest --dry-run --no-llm --check error-patterns
vlogdigest                           # run and notify
```

The config path defaults to `$VLOGDIGEST_CONFIG`, then `./config.yaml`.
The exit code is 0 on success, 1 if a check, the LLM or the notification
failed (the digest is still sent when possible), and 2 for config errors.

Run it from cron, a systemd timer or a Kubernetes CronJob; see
[`deploy/kubernetes/cronjob.yaml`](deploy/kubernetes/cronjob.yaml).

## Configuration

[`config.example.yaml`](config.example.yaml) documents every option. In
short:

```yaml
victorialogs:
  url: http://victorialogs:9428
  username: ${VL_USERNAME:-}        # ${ENV} works in every string
  password: ${VL_PASSWORD:-}
window: 24h
baseline: {periods: 7, period: 1d}
checks:
  - name: volume-by-host
    type: volume
    filter: "hostname:*"            # any LogsQL filter
    by: [hostname]                  # stats by these fields
    min_count: 200
  - name: error-patterns
    type: patterns
    filter: 'level:~"(?i)^(err|error|crit|fatal)$"'
    by: [hostname, unit]
    normalize_fields: [unit]        # session-12.scope == session-345.scope
    ignore: ['Interface "veth<N>" not found']
llm:
  enabled: true
  url: http://localhost:11434
  model: gpt-oss:20b
notify:
  ntfy: {url: https://ntfy.sh, topic: my-digest}
```

## Notifications

Configure any combination under `notify`; each gets the digest, and one
failing does not stop the others. With none configured, the report is
printed to stdout.

- **ntfy**: the short version as a Markdown push notification, with
  priority from the overall level.
- **email**: the full report over SMTP (`starttls`, `ssl` or `none`), as
  HTML with the Markdown as the plain-text alternative, marked important
  when the level is high.
- **script**: runs a command of your choice, with the digest as JSON on
  stdin and `VLOGDIGEST_TITLE`, `VLOGDIGEST_LEVEL`, `VLOGDIGEST_FINDINGS`
  and `VLOGDIGEST_QUIET` in the environment. Use it for Slack, Matrix,
  Gotify, writing a web page, or anything else. For example:

  ```sh
  #!/bin/sh
  # Post the short digest to a Slack incoming webhook.
  jq '{text: (.title + "\n" + .short)}' | curl -fsS -H 'Content-Type: application/json' -d @- "$SLACK_WEBHOOK"
  ```

The JSON is what `output.json` contains (`level` is `ok`, `low`, `medium`
or `high`; `assessment` is the LLM's answer or null; `checks` lists every
finding), plus `title`, `short` (the notification text) and `markdown`
(the full report).

## Authentication and TLS

- **VictoriaLogs**: `username`/`password` (basic auth, e.g. vmauth) or
  `bearer_token`, plus any `headers`.
- **Ollama** has no auth of its own. For a reverse proxy in front of it, or
  the Ollama cloud API, set `llm.api_key` (sent as a bearer token) or
  `llm.username`/`llm.password`, plus any `llm.headers`.
- **ntfy**: `token`, or `username`/`password`. **SMTP**: `username`/`password`.

For a private CA, set `ca_file` on `victorialogs`, `llm`, `notify.ntfy` or
`notify.email` to a PEM bundle. It is added to the system trust store, not
used instead of it. Setting `SSL_CERT_FILE` works too. The container image
has no certificates of yours in it: mount the CA at runtime, as the
[Kubernetes example](deploy/kubernetes/cronjob.yaml) does. `verify_tls:
false` turns verification off where you really need that.

Python 3.13 and later check certificates strictly: a CA certificate needs
the `keyUsage` extension, which older home-made CAs sometimes lack.

## Check fields


| Field | Types | Meaning |
|---|---|---|
| `filter` | all | LogsQL filter (no pipes); default `*` |
| `pipes` | all | extra LogsQL pipes before the stats, starting with `\|` |
| `by` | all | fields to group by |
| `normalize_fields` | all | `by` fields whose values get numbers and ids collapsed |
| `ignore` | all | regexes matched against `field=value … message` |
| `severity` | all | `info`, `warning` or `critical`; sets the priority without an LLM |
| `description` | all | shown in the report and given to the LLM |
| `max_findings` | all | findings (or summary rows) shown per check (default 20) |
| `samples` | all | example lines per finding: the earliest and the latest (default 2 for threshold and patterns, else 0) |
| `limit` | all | maximum groups per query (default 5000) |
| `min_count`, `ratio`, `zscore`, `silent_min` | volume | see the example config |
| `threshold` | threshold | flag groups with at least this many lines (or of `value`) |
| `value` | threshold, summary | LogsQL stats function to count per group instead of lines, e.g. `count_uniq(dst_port)`; default `count()` |
| `new_min_count`, `min_count`, `spike_ratio` | patterns | see the example config |

## Links and example lines

Set `victorialogs.ui_url` to the web UI (vmui), e.g.
`https://victorialogs.example.com/select/vmui`, and each finding links to
its lines over the window (volume findings: the window and the baseline
period before it). The link's query is the check's filter and pipes plus
an exact filter on the group, without a time filter, so you can widen the
time range in the UI to see what came before. For a pattern it filters on
the collapsed message, and for normalized fields on all the raw values
behind the group:

```
("Failed password" or "Invalid user") | extract "from <src_ip> "
  | filter hostname:="web1" unit:in("session-12.scope", "session-345.scope") src_ip:="192.0.2.7"
```

The report shows a threshold finding's earliest and latest lines (lines
that say the same thing show once), and a pattern finding's latest line in
place of the pattern. Findings with the same group share one item, and the
most severe checks come first, after a line that links to each section.
The HTML mail has no tables and lets long values wrap, so it reads on a
phone.

## Login summaries

There is no single log format for a successful login, but most programs
log one line per login with the user and the source address. A `summary`
check with one conditional `extract_regexp` per format collects them in
one list: see `logins` in the example config, which covers OpenSSH,
Proxmox VE, OPNsense, Synology DSM, MikroTik RouterOS, Argo CD and
authentik (whose JSON events carry `user.username` and `client_ip`). Add a
line for each program you run. Some programs don't log successful logins
at all (Home Assistant, Grafana with an OAuth proxy): for those behind an
identity provider, its login events are the next best thing.

## LLM notes

- vlogdigest talks to Ollama through the official
  [`ollama`](https://pypi.org/project/ollama/) client library.
- The model sees only the findings, with at most two example lines of 300
  characters each, and the summary rows, so 8–20B local models do a good job.
  `gpt-oss:20b` (fits in 16 GB VRAM) works well; `qwen3:8b` is a fair
  fallback. Models are tried in order: `model`, then `fallback_models`.
- The input has to fit in `num_ctx` (16384 by default) with
  `answer_tokens` (4096) to spare for the answer. On a busy day vlogdigest
  first sends fewer and shorter example lines, then fewer findings per
  check, and logs that it did; raise `num_ctx` if that happens often. An
  answer cut off by a full context is reported as such.
- Use `llm.context` to describe your environment ("backup1 only runs at
  night", "we just migrated from X to Y"). It makes the triage much better.
- `redact: true` (the default) replaces IPs and e-mail addresses with
  placeholders like `<ip-1>` before sending, and restores them in the
  answer. Add your own regexes in `redact_patterns`. Consider this
  required for cloud models.

## Development

```sh
uv sync                     # creates .venv with the dev tools, from uv.lock
uv run pytest -q && uv run ruff check . && uv run ruff format --check .
uv run vlogdigest --dry-run -v
```

Ruff runs with every rule enabled (`select = ["ALL"]`); the few exceptions
are listed with their reasons in `pyproject.toml`. The `lint` workflow runs
it on every push.

Dependencies are pinned in `uv.lock`; after changing them in
`pyproject.toml`, run `uv lock` and commit both.

## License

Apache License 2.0, see [LICENSE](LICENSE).
