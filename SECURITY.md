# Security Policy

## Reporting a vulnerability

Please report security issues privately via a GitHub Security Advisory (or by
opening an issue marked **security** if advisories are unavailable). Do not
disclose publicly until a fix is available.

## Threat model

SigmaForge accepts **untrusted Sigma rules** (YAML) from clients and converts
them to query strings. It does not execute the rules, connect to any SIEM, or
store input. The primary risks are denial-of-service via pathological input and
information disclosure via verbose errors.

## Built-in mitigations

| Risk | Mitigation |
|---|---|
| Arbitrary code execution via YAML | Parsing uses `yaml.safe_load` only (regression-tested). No `!!python/...` tags are constructed. |
| YAML "billion laughs" / alias bomb | Anchors/aliases are rejected before parsing (`_NoAliasSafeLoader`), so exponential expansion can't occur even under safe_load. |
| Oversized input / memory abuse | Rule capped at `SIGMAFORGE_MAX_RULE_BYTES` (32 KB); request body capped at `SIGMAFORGE_MAX_BODY_BYTES` (64 KB) **while streaming** — a chunked/`Transfer-Encoding` body with no `Content-Length` is also bounded, not just header-checked. |
| Regex denial of service | The rule-`id` sanitizer uses plain string operations, not a backtracking regex (an earlier pattern was cubic on a long run of spaces and could stall the process with one request). Regression-tested at the 32 KB cap. |
| CPU exhaustion / super-linear blowup | Primary defense is **input-complexity caps enforced before conversion**: max YAML documents (`MAX_YAML_DOCS`), max detection values (`MAX_DETECTION_ITEMS`), max condition length (`MAX_CONDITION_LEN`), plus the tight byte cap. This bounds the *work*, not just the request. A per-conversion wall-clock timeout (`SIGMAFORGE_CONVERT_TIMEOUT_S`, 10 s → HTTP 504) is a **secondary backstop only** — a timed-out worker thread is not force-killed, so the complexity caps are what actually prevent a small rule from causing large work. For extreme exposure, additionally run conversions in a process pool that can terminate. |
| Abuse / floods | Per-IP fixed-window rate limit (`SIGMAFORGE_RATE_PER_MIN`, default 60). The tracking table is size-bounded (stale entries evicted) so forged IPs cannot grow it without limit. Client IP is taken from the **rightmost** `X-Forwarded-For` hop when `TRUST_PROXY` is set (the value your trusted proxy observed), not the spoofable leftmost. |
| Info disclosure | Only pySigma/validation errors (which describe the submitted rule) are returned at HTTP 400. Any unexpected internal exception falls through to a generic HTTP 500 (`"Internal error during conversion."`); its detail is shown only when `SIGMAFORGE_DEBUG_ERRORS=1`. Interactive API docs are disabled. |
| Clickjacking / MIME | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and a strict `Content-Security-Policy` (`default-src 'self'`, no `unsafe-inline`) on every response. The frontend builds all DOM from `textContent` (no `innerHTML` of dynamic data). |
| Cross-origin abuse | CORS is off by default; enable explicit origins via `SIGMAFORGE_CORS_ORIGINS`. Non-JSON content types (the only ones a cross-site page can send without a preflight) are rejected. |
| DNS rebinding | Requests whose `Host` header is not in `SIGMAFORGE_ALLOWED_HOSTS` (default `localhost`, `127.0.0.1`, `::1`) get HTTP 400, so a web page that rebinds its domain to loopback cannot reach a local instance. |
| Query injection via the table field | The optional KQL target table must be a plain identifier (letters, digits, underscore). It is written verbatim at the start of the query, so pipes, newlines and comments are rejected. Rule values are escaped by the pySigma backends. |
| Supply chain (install) | `start.sh` downloads a pinned `uv` release and verifies its SHA-256 before running it. Python packages are installed from `requirements.lock` with `--require-hashes`, so every package, including transitive ones, must match a recorded hash. The Docker image installs from the same lock file. |
| Local port squatting | `start.sh` only reports "already running" for a process it started itself (pidfile + process check). If another program holds the port it stops with an error instead of opening the browser to it. |

## Operator responsibilities for public deployment

The in-process rate limiter and thread-based timeout are best-effort and scoped
to a single worker. For internet-facing deployments you should also:

1. **Terminate TLS and set request timeouts at a reverse proxy** (nginx/Caddy/etc.).
2. **Set `SIGMAFORGE_TRUST_PROXY=1` only behind exactly one trusted proxy** — the
   code reads the rightmost `X-Forwarded-For` hop, which assumes a single proxy
   appends the real peer. With multiple proxies, strip/normalize the header at the
   edge or use uvicorn `--forwarded-allow-ips`. Do **not** set it when directly exposed.
3. **Set `SIGMAFORGE_ALLOWED_HOSTS`** to the hostname(s) the app is served under, and
   **`SIGMAFORGE_CORS_ORIGINS`** to your exact front-end origin(s).
4. Run behind a shared rate limiter / WAF if exposed to high traffic (the built-in
   limiter is per-process and resets on restart).
5. Keep dependencies patched: edit `requirements.txt`, regenerate the lock with
   `uv pip compile requirements.txt --universal --python-version 3.13 --generate-hashes --no-header -o requirements.lock`,
   then run `pip-audit -r requirements.lock`.

## Known advisories in dependencies

| Advisory | Package | Assessment |
|---|---|---|
| PYSEC-2026-2447 | `diskcache 5.6.3` (transitive, via pySigma) | **Not exploitable in this app.** The flaw is pickle-based RCE that requires an attacker with **write access to the on-disk cache directory**. Remote API clients have no filesystem access; the container runs non-root with a private cache dir. SigmaForge imports pySigma backends directly and does not use the plugin cache at runtime. `5.6.3` is the latest release (no upstream fix exists yet); this will be bumped when pySigma/diskcache ship a patched version. Run the app with a read-only or non-shared cache directory to keep it non-writable by untrusted local processes. |

Re-check with `pip-audit` after each dependency update.

## Configuration reference

All settings are environment variables (see `backend/config.py`):
`SIGMAFORGE_MAX_RULE_BYTES`, `SIGMAFORGE_MAX_BODY_BYTES`, `SIGMAFORGE_MAX_TABLE_LEN`,
`SIGMAFORGE_MAX_YAML_DOCS`, `SIGMAFORGE_MAX_DETECTION_ITEMS`, `SIGMAFORGE_MAX_CONDITION_LEN`,
`SIGMAFORGE_CONVERT_TIMEOUT_S`, `SIGMAFORGE_RATE_PER_MIN`, `SIGMAFORGE_TRUST_PROXY`,
`SIGMAFORGE_ALLOWED_HOSTS`, `SIGMAFORGE_CORS_ORIGINS`, `SIGMAFORGE_DEBUG_ERRORS`.
