"""API + security tests using FastAPI's TestClient."""
import pathlib
import sys

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.main import app  # noqa: E402
from backend import config  # noqa: E402

# The app only answers for allow-listed Host headers (localhost by default).
client = TestClient(app, base_url="http://localhost")
APT29 = (ROOT / "samples" / "apt29_cmdline.yml").read_text(encoding="utf-8")


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_platforms_list():
    r = client.get("/api/platforms")
    keys = {p["key"] for p in r.json()}
    assert keys == {"splunk", "sentinel", "defender", "elastic"}


def test_convert_splunk_ok():
    r = client.post("/api/convert", json={"rule": APT29, "platform": "splunk"})
    assert r.status_code == 200
    body = r.json()
    assert "Sysmon/Operational" in body["queries"][0]
    assert body["language"] == "SPL"


def test_convert_bad_platform_returns_400():
    r = client.post("/api/convert", json={"rule": APT29, "platform": "nope"})
    assert r.status_code == 400
    assert "error" in r.json()


def test_convert_kql_no_table_returns_400_friendly():
    r = client.post("/api/convert", json={"rule": APT29, "platform": "sentinel"})
    assert r.status_code == 400
    assert "target table" in r.json()["error"].lower()


def test_oversized_rule_rejected():
    big = "a: " + ("x" * (config.MAX_RULE_BYTES + 10))
    r = client.post("/api/convert", json={"rule": big, "platform": "splunk"})
    # Pydantic validator -> 422; middleware body cap -> 413. Either is a rejection.
    assert r.status_code in (413, 422)


def test_security_headers_present():
    r = client.get("/api/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")


def test_no_unsafe_inline_in_csp():
    r = client.get("/api/health")
    assert "unsafe-inline" not in r.headers.get("Content-Security-Policy", "")


def test_docs_disabled():
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_frontend_served():
    r = client.get("/")
    assert r.status_code == 200
    assert "SIGMA" in r.text


def test_malicious_yaml_no_code_exec():
    # A python/object YAML tag must NOT be constructed (safe_load only).
    payload = "!!python/object/apply:os.system ['echo pwned']"
    r = client.post("/api/convert", json={"rule": payload, "platform": "splunk"})
    # Should be a clean 400 conversion error, never a 500 / execution.
    assert r.status_code == 400


def test_alias_bomb_rejected_400():
    bomb = (
        'a: &a ["x","x","x","x","x"]\n'
        "b: &b [*a,*a,*a,*a,*a]\n"
        "detection:\n  sel: *b\n  condition: sel\n"
    )
    r = client.post("/api/convert", json={"rule": bomb, "platform": "splunk"})
    assert r.status_code == 400
    assert "alias" in r.json()["error"].lower() or "anchor" in r.json()["error"].lower()


def test_unexpected_internal_error_is_sanitized_500(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret /srv/internal/path leaked here")

    monkeypatch.setattr("backend.main.convert", boom)
    r = client.post("/api/convert", json={"rule": "title: x", "platform": "splunk"})
    assert r.status_code == 500
    assert "secret" not in r.text and "/srv/internal" not in r.text
    assert r.json()["error"] == "Internal error during conversion."


def test_client_ip_uses_rightmost_hop_when_proxy_trusted(monkeypatch):
    from types import SimpleNamespace

    from backend.main import _client_ip

    monkeypatch.setattr(config, "TRUST_PROXY", True)
    req = SimpleNamespace(
        headers={"x-forwarded-for": "1.1.1.1, 2.2.2.2, 9.9.9.9"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    # Rightmost = the hop our trusted proxy observed; leftmost is client-spoofable.
    assert _client_ip(req) == "9.9.9.9"


# --- Host header allowlist (DNS-rebinding protection) -------------------------
def test_unknown_host_header_rejected():
    r = client.get("/api/health", headers={"Host": "evil.example:8807"})
    assert r.status_code == 400
    assert r.json()["error"] == "Invalid Host header."


def test_unknown_host_cannot_convert_or_load_frontend():
    hdr = {"Host": "rebind.attacker.test"}
    assert client.post(
        "/api/convert", json={"rule": APT29, "platform": "splunk"}, headers=hdr
    ).status_code == 400
    assert client.get("/", headers=hdr).status_code == 400


def test_loopback_hosts_allowed():
    for host in ("localhost:8807", "127.0.0.1:8807", "127.0.0.1", "[::1]:8807", "LOCALHOST"):
        assert client.get("/api/health", headers={"Host": host}).status_code == 200, host


def test_host_lookalikes_rejected():
    for host in ("localhost.evil.example", "127.0.0.1.evil.example", "evil.example#localhost", ""):
        assert client.get("/api/health", headers={"Host": host}).status_code == 400, host


def test_host_check_can_be_widened(monkeypatch):
    monkeypatch.setattr(config, "ALLOWED_HOSTS", frozenset({"sigma.example.com"}))
    assert client.get("/api/health", headers={"Host": "sigma.example.com"}).status_code == 200
    assert client.get("/api/health", headers={"Host": "localhost"}).status_code == 400
    monkeypatch.setattr(config, "ALLOWED_HOSTS", frozenset({"*"}))
    assert client.get("/api/health", headers={"Host": "anything.example"}).status_code == 200


# --- Cross-site request shapes -------------------------------------------------
def test_non_json_content_type_rejected():
    # A cross-site page can only send these content types without a preflight.
    import json as _json

    body = _json.dumps({"rule": APT29, "platform": "splunk"})
    for ct in ("text/plain", "application/x-www-form-urlencoded"):
        r = client.post("/api/convert", content=body, headers={"Content-Type": ct})
        assert r.status_code == 422, ct


# --- Table name validation ------------------------------------------------------
def test_table_injection_rejected_400():
    proc = (ROOT / "samples" / "proc_creation_whoami.yml").read_text(encoding="utf-8")
    for bad in ("X | take 1 //", "T\nunion *", "a;b", "DeviceProcessEvents ", "1abc", "a-b"):
        r = client.post(
            "/api/convert", json={"rule": proc, "platform": "defender", "table": bad}
        )
        if bad.strip() == "DeviceProcessEvents":
            assert r.status_code == 200          # surrounding whitespace is trimmed
        else:
            assert r.status_code == 400, bad
            assert "table name" in r.json()["error"].lower()


# --- Regex denial of service in the id sanitizer -------------------------------
def test_id_line_with_long_whitespace_run_is_fast():
    import time

    rule = "title: t\nid:" + " " * 30000 + 'a"b"c\n' + APT29.split("\n", 2)[2]
    start = time.perf_counter()
    r = client.post("/api/convert", json={"rule": rule, "platform": "splunk"})
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"sanitizer took {elapsed:.1f}s"
    assert r.status_code in (200, 400)
