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

## Quick start (Ubuntu / Linux / macOS)

**1. Install git** (a fresh Ubuntu does not include it):

```bash
sudo apt update
sudo apt install -y git
```

**2. Download and start SigmaForge:**

```bash
git clone https://github.com/ChrisHuber1/sigmaforge.git
cd sigmaforge
./start.sh
```

The first run takes a minute or two. `start.sh` downloads a private Python 3.13
and the dependencies into the `sigmaforge` folder, starts the app, and opens
<http://127.0.0.1:8807> in your browser.

**3. Convert a rule:** click **Load example** (or paste your own Sigma rule),
pick a platform, and press **Translate**.

**Stopping and restarting:** press Ctrl+C in the terminal to stop. To start
again, run `./start.sh` from the `sigmaforge` folder; later runs skip the setup
and start in a second or two.

What `start.sh` does and does not do:

- Works on any Ubuntu release from 20.04 up, regardless of the system Python.
- Installs nothing system-wide and does not need `sudo` (unless the machine has
  neither `curl` nor `wget`). It refuses to run as root.
- Verifies what it downloads: the `uv` tool is a pinned release checked against
  a SHA-256, and every Python package is installed from `requirements.lock`
  with hash checking.
- Listens on your own machine only (`127.0.0.1`).

### Options

Set these in front of the command, for example `SIGMAFORGE_PORT=8808 ./start.sh`.

| Variable | Default | Purpose |
|---|---|---|
| `SIGMAFORGE_PORT` | `8807` | Port to listen on |
| `SIGMAFORGE_HOST` | `127.0.0.1` | Address to listen on. `0.0.0.0` makes it reachable from other machines at `http://<this-machine-ip>:8807` |
| `SIGMAFORGE_NO_BROWSER` | *(unset)* | Set to `1` to skip opening a browser |

`./start.sh --install-only` runs the setup and exits without starting the app.

### Troubleshooting

| Message or symptom | What to do |
|---|---|
| `Port 8807 is already in use by another program` | Another program has the port. Close it, or run `SIGMAFORGE_PORT=8808 ./start.sh` |
| `SigmaForge is already running` | It is already started in another terminal. Use the browser tab, or stop that one with Ctrl+C first |
| `Do not run this with sudo` | Run `./start.sh` as your normal user |
| `Could not download uv` or `Dependency install failed` | The first run needs internet access to github.com and pypi.org. Check the connection and run `./start.sh` again |
| `failed its integrity check` | A download did not match its expected checksum, so nothing was installed. Run it again; if it repeats, do not bypass it, report it |
| `Permission denied` running `./start.sh` | Run `bash start.sh` |
| The browser did not open | Open <http://127.0.0.1:8807> yourself |

### Updating and uninstalling

```bash
cd sigmaforge
git pull          # then ./start.sh; it re-runs setup only if the dependencies changed
```

To uninstall, delete the `sigmaforge` folder. Everything it installed is inside it.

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

Browsing to `http://localhost:8807` on the Docker host works as is. To reach it by
any other hostname or IP, name it in `SIGMAFORGE_ALLOWED_HOSTS`; requests for
other hosts get HTTP 400.
Runs as a non-root user with a healthcheck. Terminate TLS and set request
timeouts at a reverse proxy in front of it (see `SECURITY.md`).

## Configuration

All app settings are environment variables (`backend/config.py`); defaults are safe
for local use. (`SIGMAFORGE_HOST`, `SIGMAFORGE_PORT` and `SIGMAFORGE_NO_BROWSER` are
`start.sh` options, listed above.)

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
# If you used start.sh:
.tools/uv pip install --python venv/bin/python -r requirements-dev.txt
venv/bin/python -m pytest -q

# If you built the venv yourself with pip:
venv/bin/pip install -r requirements-dev.txt
venv/bin/python -m pytest -q
```

43 tests cover all four backends, id sanitization (including a regex
denial-of-service regression), KQL table validation, oversized and malicious
input, the Host header allowlist, cross-site request shapes, security headers,
disabled docs, and a `yaml.safe_load` (no code execution) regression.

## Security

SigmaForge accepts untrusted Sigma YAML, so it is built defensively:

- Parses with `yaml.safe_load` only, rejects YAML aliases, and caps input size
  and complexity before converting.
- Answers only for `localhost` / `127.0.0.1` by default (Host header allowlist),
  rejects non-JSON request bodies, and leaves CORS off.
- Accepts only plain identifiers as a KQL target table.
- Sanitizes errors and sends strict security headers with a `default-src 'self'`
  CSP (no `unsafe-inline`).
- Installs from a hash-locked dependency set.

See **[SECURITY.md](SECURITY.md)** for the threat model, the known dependency
advisory, and the public-deployment checklist. To report a vulnerability, use
**Security → Report a vulnerability** on the GitHub repo.

## API

| Method | Path | Body / result |
|---|---|---|
| `GET` | `/api/platforms` | list of `{key, label, language, accepts_table}` |
| `POST` | `/api/convert` | JSON `{rule, platform, table?}` → `{platform, language, queries[], warnings[]}`; errors return `{error}` with HTTP 400 |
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
  Enter it in the **Table** box that appears for KQL targets (letters, digits and
  underscores only, e.g. `DeviceProcessEvents`).
- Splunk and Elasticsearch backends are lenient and pass unmapped fields through.

## Project layout

```
backend/
  engine.py        # pySigma wrapper + platform registry (add a platform in one place)
  main.py          # FastAPI app + REST API
  config.py        # all SIGMAFORGE_* settings
frontend/          # two-pane UI (no build step, vanilla JS)
samples/           # example Sigma rules
tests/             # pytest suite
start.sh           # one-step setup + launcher (Linux / macOS)
run.bat            # launcher (Windows)
requirements.txt   # direct dependencies (edit this one)
requirements.lock  # full hash-locked set generated from it (what gets installed)
Dockerfile
SECURITY.md
```

## Adding a platform

Add the backend/pipeline plugin to `requirements.txt`, regenerate
`requirements.lock` (command in `SECURITY.md`), add one `Platform(...)` row to
`PLATFORMS` in `backend/engine.py`, and it appears in the dropdown automatically.

## License

MIT (see `LICENSE`). Built on the LGPL-2.1 [pySigma](https://github.com/SigmaHQ/pySigma)
engine and its backend plugins — full attribution in [NOTICE.md](NOTICE.md).
