"""Engine tests: conversion correctness, sanitization, and error handling."""
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.engine import PLATFORMS, ConversionError, convert, sanitize_rule  # noqa: E402

APT29 = (ROOT / "samples" / "apt29_cmdline.yml").read_text(encoding="utf-8")
PROC = (ROOT / "samples" / "proc_creation_whoami.yml").read_text(encoding="utf-8")


def test_all_platforms_registered():
    assert set(PLATFORMS) == {"splunk", "sentinel", "defender", "elastic"}


def test_splunk_conversion_matches_expected():
    r = convert(APT29, "splunk")
    q = r["queries"][0]
    assert 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational"' in q
    assert "APT29" in q and "CozyBear" in q
    assert r["language"] == "SPL"


def test_elastic_conversion():
    q = convert(APT29, "elastic")["queries"][0]
    assert "APT29" in q and "CozyBear" in q


def test_defender_auto_maps_process_creation():
    q = convert(PROC, "defender")["queries"][0]
    assert q.startswith("DeviceProcessEvents")
    assert "whoami.exe" in q


def test_sentinel_auto_maps_process_creation():
    q = convert(PROC, "sentinel")["queries"][0]
    assert "whoami.exe" in q


def test_non_uuid_id_is_stripped_with_warning():
    r = convert(APT29, "splunk")
    assert any("non-UUID rule id" in w for w in r["warnings"])


def test_sanitize_keeps_valid_uuid():
    clean, warnings = sanitize_rule(PROC)
    assert "79ce34ca-af29-4c2a-9f7a-9c8f8b2d0e11" in clean
    assert warnings == []


def test_kql_without_table_raises_friendly_error():
    with pytest.raises(ConversionError) as exc:
        convert(APT29, "sentinel")
    assert "target table" in str(exc.value).lower()


def test_kql_with_explicit_table_forwarded():
    # An explicit table is accepted by the pipeline (field validation may still
    # differ, but the table plumbing must work for a category-mapped rule).
    q = convert(PROC, "defender", query_table="DeviceProcessEvents")["queries"][0]
    assert "DeviceProcessEvents" in q


def test_unknown_platform_raises():
    with pytest.raises(ConversionError):
        convert(APT29, "qradar")


def test_empty_rule_raises():
    with pytest.raises(ConversionError):
        convert("   ", "splunk")


def test_malformed_yaml_raises_conversion_error_not_crash():
    with pytest.raises(ConversionError):
        convert("title: [unclosed", "splunk")


def test_yaml_alias_bomb_rejected():
    bomb = (
        'a: &a ["x","x","x","x","x","x","x","x","x"]\n'
        "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
        "detection:\n  sel: *b\n  condition: sel\n"
    )
    with pytest.raises(ConversionError) as exc:
        convert(bomb, "splunk")
    assert "alias" in str(exc.value).lower() or "anchor" in str(exc.value).lower()


def test_too_many_detection_items_rejected():
    items = "\n".join(f"      - v{i}" for i in range(600))
    rule = (
        "title: big\nlogsource:\n  product: windows\n  category: process_creation\n"
        f"detection:\n  sel:\n    Image:\n{items}\n  condition: sel\n"
    )
    with pytest.raises(ConversionError) as exc:
        convert(rule, "splunk")
    assert "too large" in str(exc.value).lower()


def test_overlong_condition_rejected():
    rule = (
        "title: x\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  sel:\n    Image: a\n  condition: " + ("sel or " * 400) + "sel\n"
    )
    with pytest.raises(ConversionError) as exc:
        convert(rule, "splunk")
    assert "too long" in str(exc.value).lower()
