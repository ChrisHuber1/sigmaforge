"""
SigmaForge runtime configuration, all overridable via environment variables.

Defaults are safe for local use. For a public deployment, set at least:
  SIGMAFORGE_CORS_ORIGINS  (comma-separated allowed origins, or "" to disable CORS)
  SIGMAFORGE_RATE_PER_MIN  (per-IP request budget)
  SIGMAFORGE_TRUST_PROXY=1 (if behind a reverse proxy that sets X-Forwarded-For)
"""
from __future__ import annotations

import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


# --- Request / input limits (DoS protection) ---------------------------------
# Sigma rules are tiny; a tight cap still fits any real rule and shrinks the
# CPU/expansion surface. Bytes.
MAX_RULE_BYTES: int = _int("SIGMAFORGE_MAX_RULE_BYTES", 32 * 1024)          # 32 KB
MAX_BODY_BYTES: int = _int("SIGMAFORGE_MAX_BODY_BYTES", 64 * 1024)          # 64 KB
MAX_TABLE_LEN: int = _int("SIGMAFORGE_MAX_TABLE_LEN", 200)

# Complexity caps enforced before conversion (bound small-input/large-work DoS).
MAX_YAML_DOCS: int = _int("SIGMAFORGE_MAX_YAML_DOCS", 20)
MAX_DETECTION_ITEMS: int = _int("SIGMAFORGE_MAX_DETECTION_ITEMS", 500)
MAX_CONDITION_LEN: int = _int("SIGMAFORGE_MAX_CONDITION_LEN", 2000)

# Conversion wall-clock timeout (seconds). Guards against pathological rules.
CONVERT_TIMEOUT_S: float = float(os.environ.get("SIGMAFORGE_CONVERT_TIMEOUT_S", "10"))

# --- Rate limiting -----------------------------------------------------------
RATE_PER_MIN: int = _int("SIGMAFORGE_RATE_PER_MIN", 60)                    # 0 disables
TRUST_PROXY: bool = _bool("SIGMAFORGE_TRUST_PROXY", False)

# --- CORS --------------------------------------------------------------------
# Comma-separated origins. Empty string => no CORS headers (same-origin only).
_cors = os.environ.get("SIGMAFORGE_CORS_ORIGINS", "").strip()
CORS_ORIGINS: list[str] = [o.strip() for o in _cors.split(",") if o.strip()]

# --- Host header allowlist (DNS-rebinding protection) ------------------------
# Comma-separated hostnames the app answers for. A web page that rebinds its
# own domain to 127.0.0.1 still sends its own name in the Host header, so
# refusing unknown hosts keeps it from talking to a local instance.
# Set to your public hostname(s) when deploying, or "*" to disable the check.
_hosts = os.environ.get("SIGMAFORGE_ALLOWED_HOSTS", "localhost,127.0.0.1,::1").strip()
ALLOWED_HOSTS: frozenset[str] = frozenset(
    h.strip().lower().strip("[]") for h in _hosts.split(",") if h.strip()
)

# --- Error verbosity ---------------------------------------------------------
# When False (default for public), 500s return a generic message with no internals.
DEBUG_ERRORS: bool = _bool("SIGMAFORGE_DEBUG_ERRORS", False)
