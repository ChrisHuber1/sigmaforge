"""
SigmaForge conversion engine.

Wraps the open-source pySigma library + backend/pipeline plugins to convert
Sigma detection rules into target SIEM query languages. This is the same engine
family that powered Uncoder.io's free Sigma->query translation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

import yaml
from yaml.events import AliasEvent

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from . import config

# Backends
from sigma.backends.splunk import SplunkBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.elasticsearch import LuceneBackend

# Pipelines
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.elasticsearch import ecs_windows


@dataclass(frozen=True)
class Platform:
    key: str
    label: str
    language: str           # display name of the output query language
    backend: Callable       # backend class
    pipeline: Callable | None  # pipeline factory or None
    # KQL targets (Sentinel/Defender) need a target table when the rule's
    # logsource category can't be auto-mapped. If True, an optional table name
    # is forwarded to the pipeline factory as query_table.
    accepts_table: bool = False


# Registry of supported conversion targets. Add a row here to add a platform.
PLATFORMS: dict[str, Platform] = {
    "splunk": Platform(
        key="splunk", label="Splunk", language="SPL",
        backend=SplunkBackend, pipeline=splunk_windows_pipeline,
    ),
    "sentinel": Platform(
        key="sentinel", label="Microsoft Sentinel", language="KQL",
        backend=KustoBackend, pipeline=azure_monitor_pipeline, accepts_table=True,
    ),
    "defender": Platform(
        key="defender", label="Microsoft Defender XDR", language="KQL",
        backend=KustoBackend, pipeline=microsoft_xdr_pipeline, accepts_table=True,
    ),
    "elastic": Platform(
        key="elastic", label="Elasticsearch (Lucene / ECS)", language="Lucene",
        backend=LuceneBackend, pipeline=ecs_windows,
    ),
}


class ConversionError(Exception):
    """Raised when a Sigma rule cannot be parsed or converted (user-facing, safe)."""


class _NoAliasSafeLoader(yaml.SafeLoader):
    """
    SafeLoader that refuses YAML aliases. Anchors + aliases allow exponential
    ("billion laughs") expansion that can exhaust memory/CPU even under safe_load.
    Sigma rules never legitimately need aliases, so we reject them outright and
    thereby keep parse-time bounded by input size.
    """

    def compose_node(self, parent, index):  # type: ignore[override]
        if self.check_event(AliasEvent):
            raise yaml.YAMLError("YAML aliases are not permitted.")
        return super().compose_node(parent, index)


def _count_leaves(obj) -> int:
    """Count scalar leaves in a nested dict/list (a rough detection-size metric)."""
    if isinstance(obj, dict):
        return sum(_count_leaves(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(_count_leaves(v) for v in obj)
    return 1


def _precheck_complexity(yaml_text: str) -> None:
    """
    Bound conversion work at the input gate: reject YAML alias bombs, excessive
    document counts, oversized detection blocks, and pathological condition
    strings BEFORE handing the rule to pySigma. This is the real defense against
    small-input/large-work denial of service; the request timeout is only a
    secondary backstop (a timed-out worker thread cannot be force-killed).
    """
    try:
        docs = list(yaml.load_all(yaml_text, Loader=_NoAliasSafeLoader))
    except yaml.YAMLError as exc:
        if "alias" in str(exc).lower():
            raise ConversionError(
                "YAML anchors/aliases are not permitted (they can encode "
                "denial-of-service payloads)."
            ) from exc
        raise ConversionError("Could not parse rule: invalid YAML.") from exc
    except RecursionError as exc:
        raise ConversionError("Rule is nested too deeply.") from exc

    if len(docs) > config.MAX_YAML_DOCS:
        raise ConversionError(f"Too many YAML documents (max {config.MAX_YAML_DOCS}).")

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        detection = doc.get("detection")
        if isinstance(detection, dict):
            leaves = sum(
                _count_leaves(v) for k, v in detection.items() if k != "condition"
            )
            if leaves > config.MAX_DETECTION_ITEMS:
                raise ConversionError(
                    f"Rule detection is too large (max {config.MAX_DETECTION_ITEMS} values)."
                )
            cond = detection.get("condition")
            if isinstance(cond, str):
                cond_len = len(cond)
            elif isinstance(cond, list):
                cond_len = sum(len(str(c)) for c in cond)
            else:
                cond_len = 0
            if cond_len > config.MAX_CONDITION_LEN:
                raise ConversionError(
                    f"Rule condition is too long (max {config.MAX_CONDITION_LEN} chars)."
                )


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# KQL table identifiers only: letters, digits, underscore. The table is written
# verbatim at the start of the generated query, so anything else (pipes,
# newlines, comments) would let the caller rewrite the query.
_TABLE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _id_value(line: str) -> str | None:
    """
    Return the value of an `id:` line, or None if the line is not one.

    Plain string operations on purpose: an earlier regex here had three
    overlapping whitespace quantifiers and backtracked cubically on a long run
    of spaces, which let one small request stall the whole process.
    """
    stripped = line.strip()
    if not stripped.startswith("id:"):
        return None
    value = stripped[3:].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value or None


def sanitize_rule(yaml_text: str) -> tuple[str, list[str]]:
    """
    pySigma rejects Sigma rules whose `id` is not a valid UUID (many hand-written
    and training rules, incl. the TryHackMe APT29 example, use a slug instead).
    The id is metadata only and unused in detection logic, so we drop invalid ids
    and warn rather than fail the whole conversion.
    Returns (clean_yaml, warnings).
    """
    warnings: list[str] = []
    out_lines: list[str] = []
    for line in yaml_text.splitlines():
        value = _id_value(line)
        if value is not None and not _UUID_RE.fullmatch(value):
            warnings.append(
                f"Dropped non-UUID rule id '{value[:80]}' "
                "(Sigma requires a UUID; id is metadata only and does not affect the query)."
            )
            continue
        out_lines.append(line)
    return "\n".join(out_lines), warnings


def convert(yaml_text: str, platform_key: str, query_table: str | None = None) -> dict:
    """
    Convert a Sigma rule (YAML string) to the target platform's query language.
    query_table: optional target table for KQL platforms (Sentinel/Defender) when
    the rule's logsource category cannot be auto-mapped (e.g. DeviceProcessEvents).
    Returns {"platform", "language", "queries": [...], "warnings": [...]}.
    Raises ConversionError with a friendly message on any failure.
    """
    if platform_key not in PLATFORMS:
        raise ConversionError(
            f"Unknown platform '{platform_key}'. Choose one of: {', '.join(PLATFORMS)}."
        )
    if not yaml_text or not yaml_text.strip():
        raise ConversionError("No Sigma rule provided. Paste a rule in the left pane.")

    if query_table is not None:
        query_table = query_table.strip() or None
    if query_table and not _TABLE_RE.fullmatch(query_table):
        raise ConversionError(
            "Invalid table name. Use letters, digits and underscores only "
            "(e.g. DeviceProcessEvents)."
        )

    # Gate on complexity / alias bombs before any expensive parsing.
    _precheck_complexity(yaml_text)

    plat = PLATFORMS[platform_key]
    clean, warnings = sanitize_rule(yaml_text)

    # Only pySigma's own errors (SigmaError) and YAML parse errors are treated as
    # user-facing 400s; their messages describe the submitted rule, not server
    # internals. Any OTHER exception is left to propagate so the API's sanitized,
    # DEBUG-gated 500 handler governs it (no internal detail leaks by default).
    try:
        collection = SigmaCollection.from_yaml(clean)
    except SigmaError as exc:
        raise ConversionError(f"Invalid Sigma rule: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConversionError("Could not parse rule: invalid YAML.") from exc

    # Build the pipeline, forwarding query_table only where the factory supports it.
    pipeline_kwargs = {}
    if plat.accepts_table and query_table:
        pipeline_kwargs["query_table"] = query_table

    try:
        pipeline = plat.pipeline(**pipeline_kwargs) if plat.pipeline else None
        backend = plat.backend(processing_pipeline=pipeline) if pipeline else plat.backend()
        queries = backend.convert(collection)
    except SigmaError as exc:
        msg = str(exc)
        if plat.accepts_table and "table name" in msg.lower():
            raise ConversionError(
                f"{plat.label} needs a target table. The rule's logsource has no "
                "category that maps to a KQL table (e.g. process_creation -> "
                "DeviceProcessEvents). Set a target table (e.g. DeviceProcessEvents) "
                "and convert again."
            ) from exc
        raise ConversionError(f"Conversion to {plat.label} failed: {msg}") from exc

    return {
        "platform": plat.label,
        "language": plat.language,
        "queries": [str(q) for q in queries],
        "warnings": warnings,
    }
