# SigmaForge

A self-hosted **Sigma → SIEM query converter**. Paste a [Sigma](https://github.com/SigmaHQ/sigma)
detection rule, pick a target platform, and get a ready-to-run query — the same
job the free tier of **Uncoder.io** did before it retired (July 30, 2026).

Built on the open-source [pySigma](https://github.com/SigmaHQ/pySigma) engine and
its backend plugins, so conversions stay accurate and maintained by the Sigma community.

## Supported targets

| Platform | Output language | Notes |
|---|---|---|
| Splunk | SPL | Sysmon/Windows field + source mapping |
| Microsoft Sentinel | KQL | needs a target table if logsource category can't be auto-mapped |
| Microsoft Defender XDR | KQL | maps to `DeviceProcessEvents` etc. |
| Elasticsearch | Lucene / ECS | ECS Windows field mapping |

> **QRadar (AQL)** is not bundled. Its backend (`pySigma-backend-qradar-aql` v0.3.2)
> pins `pysigma<0.12`, which is mutually exclusive with the modern pySigma (1.x) the
> Splunk/Kusto/Elastic backends require — so it **cannot share this environment on any
> OS**. (It also pins `regex==2023.12.25`, which has no Python 3.13 wheel and won't
> compile on Windows/MSVC.) To offer QRadar, run it as a **separate microservice** with
> its own pinned virtualenv and proxy to it; the `PLATFORMS` registry makes adding a
> remote target straightforward.

## Quick start (Linux / macOS)

```bash
git clone https://github.com/ChrisHuber1/sigmaforge.git
cd sigmaforge
./start.sh
```

The first run takes a minute or two: `start.sh` downloads a private Python 3.13
and the dependencies into this folder, then starts the app and opens
<http://127.0.0.1:8807>. Later runs start immediately. Press Ctrl+C to stop.

- Works on any Ubuntu release from 20.04 up, regardless of the system Python.
- Downloads are integrity-checked: the `uv` tool is a pinned release verified by
  SHA-256, and every Python package is installed from `requirements.lock` with
  hash checking.
- Nothing is installed system-wide and `sudo` is not needed (unless the machine
  has neither `curl` nor `wget`). To uninstall, delete the folder.
- Click **Load example**, pick a platform, and press **Translate** to try it.

## Quick start (Windows)

Requires Python 3.13 on `PATH`. From the repo folder:

```bat
py -3.13 -m venv venv
venv\Scripts\pip install --require-hashes -r requirements.lock
run.bat
```

Then open <http://127.0.0.1:8807>.

## Manual setup (any OS)

If you would rather manage Python yourself (3.13 required):

```bash
python3.13 -m venv venv
venv/bin/pip install --require-hashes -r requirements.lock   # Windows: venv\Scripts\pip
venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8807
```

## Docker

```bash
docker build -t sigmaforge .
docker run -p 8807:8807 \
  -e SIGMAFORGE_ALLOWED_HOSTS=sigma.example.com \
  -e SIGMAFORGE_CORS_ORIGINS=https://sigma.example.com \
  -e SIGMAFORGE_TRUST_PROXY=1 \
  sigmaforge
```

The app only answers for `localhost` / `127.0.0.1` unless `SIGMAFORGE_ALLOWED_HOSTS`
names the hostname(s) or IP it is reached by; other requests get HTTP 400.
Runs as a non-root user with a healthcheck. Terminate TLS and set request
timeouts at a reverse proxy in front of it (see `SECURITY.md`).

## Configuration

All settings are environment variables (`backend/config.py`); defaults are safe
for local use:

| Variable | Default | Purpose |
|---|---|---|
| `SIGMAFORGE_MAX_RULE_BYTES` | `32768` | Max Sigma rule size |
| `SIGMAFORGE_MAX_BODY_BYTES` | `65536` | Max request body (streaming-enforced) |
| `SIGMAFORGE_MAX_YAML_DOCS` | `20` | Max documents per submission |
| `SIGMAFORGE_MAX_DETECTION_ITEMS` | `500` | Max detection values (complexity cap) |
| `SIGMAFORGE_MAX_CONDITION_LEN` | `2000` | Max condition length |
| `SIGMAFORGE_CONVERT_TIMEOUT_S` | `10` | Per-conversion timeout (secondary backstop) |
| `SIGMAFORGE_RATE_PER_MIN` | `60` | Per-IP request budget (`0` disables) |
| `SIGMAFORGE_TRUST_PROXY` | `false` | Read client IP from rightmost `X-Forwarded-For` (single trusted proxy only) |
| `SIGMAFORGE_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Host headers the app answers for (`*` disables the check) |
| `SIGMAFORGE_CORS_ORIGINS` | *(none)* | Comma-separated allowed origins |
| `SIGMAFORGE_DEBUG_ERRORS` | `false` | Show internal error detail (dev only) |

## Testing

```bash
pip install -r requirements-dev.txt
pytest -q
```

Covers all four backends, id-sanitization, KQL table handling, oversized/malicious
input, security headers, disabled docs, and a `yaml.safe_load` (no code-exec) regression.

## Security

Accepts untrusted Sigma YAML; parses with `yaml.safe_load` only, caps input size,
times out conversions, sanitizes errors, and sends strict security headers with a
`default-src 'self'` CSP (no `unsafe-inline`). See **[SECURITY.md](SECURITY.md)** for
the full threat model and public-deployment checklist.

## API

| Method | Path | Body / result |
|---|---|---|
| `GET` | `/api/platforms` | list of `{key, label, language, accepts_table}` |
| `POST` | `/api/convert` | `{rule, platform, table?}` → `{platform, language, queries[], warnings[]}` |
| `GET` | `/api/health` | `{status, platforms}` |

Example:

```json
POST /api/convert
{ "rule": "<sigma yaml>", "platform": "splunk" }

200 OK
{
  "platform": "Splunk",
  "language": "SPL",
  "queries": ["source=\"WinEventLog:Microsoft-Windows-Sysmon/Operational\" CommandLine IN (\"*APT29*\", \"*CozyBear*\") | table CommandLine,Image,ParentImage"],
  "warnings": ["Dropped non-UUID rule id ..."]
}
```

## Notes on real-world Sigma rules

- **Non-UUID `id`**: pySigma requires a UUID `id`. Training rules (like the THM APT29
  example) use a slug. SigmaForge strips the invalid id and warns — the query is unaffected.
- **KQL strictness**: Sentinel/Defender validate every field against the target table
  schema. A rule with a proper `logsource.category` (e.g. `process_creation`) auto-maps
  fields; a bare `service: sysmon` rule with generic fields needs an explicit table.
- Splunk and Elasticsearch backends are lenient and pass unmapped fields through.

## Project layout

```
backend/
  engine.py   # pySigma wrapper + platform registry (add a platform in one place)
  main.py     # FastAPI app + REST API
frontend/
  index.html  # two-pane UI (no build step, vanilla JS)
samples/      # example Sigma rules
requirements.txt
run.bat
```

## Adding a platform

Install the backend/pipeline plugin, add one `Platform(...)` row to
`PLATFORMS` in `backend/engine.py`, and it appears in the dropdown automatically.

## License

MIT (see `LICENSE`). Built on the LGPL-2.1 [pySigma](https://github.com/SigmaHQ/pySigma)
engine and its backend plugins — full attribution in [NOTICE.md](NOTICE.md).
