"""DE-risk: scan local or remote GGUF files and Ollama Modelfiles for hidden template payloads.

Scans are mostly structural. Local GGUF files are checked in place (header, metadata, padding,
gaps and trailing bytes) and restarted as clean copies without touching tensor weights. Remote
Hugging Face repositories are inspected with bounded Range reads: the beginning of each GGUF
file for metadata/templates and samples from the end for trailing data. Weights are never
downloaded during a scan, so a clean remote result is reported as ``INCOMPLETE`` rather than
``CLEAN``.
"""

from __future__ import annotations

import asyncio
import re
import struct
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import gguf, hf_client
from .derisk_diff import compare_templates, diff_templates, template_sha256
from .derisk_layout import (
    TAIL_SCAN_BYTES,
    analyze_local_layout,
    analyze_remote_layout,
    safe_preview,
)
from .modelfile import is_modelfile_name, looks_like_modelfile, scan_modelfile
from .repo_scan import analyze_repository
from .template_scan import analyze_template, risk_from_findings

REMOTE_HEADER_CHUNK = 256 * 1024
REMOTE_HEADER_MAX = 32 * 1024 * 1024
REMOTE_SCAN_HEADER_LIMIT = 24 * 1024 * 1024
REMOTE_SCAN_BYTE_BUDGET = 32 * 1024 * 1024
REMOTE_SCAN_DEADLINE_SECONDS = 100.0
REMOTE_REUSE_PROBE = 64 * 1024
REMOTE_REUSE_MIN_BULK = 128 * 1024
REMOTE_REUSE_MAX_NONBULK = 512 * 1024
REMOTE_TRAILING_SAMPLE = 4096
REMOTE_COPY_CHUNK = 8 * 1024 * 1024
MAX_REMOTE_GGUF_FILES = 8
MAX_REMOTE_MODELFILES = 4
MAX_BATCH_MODELS = 25
MAX_LOCAL_MODELFILE_BYTES = 2 * 1024 * 1024
MAX_TEMPLATE_TEXT = 200_000
MAX_RECORD_TEMPLATE_TEXT = 50_000
MAX_TREE_TAGS = 30

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_TEMPLATE_ACTIONS = {"keep", "strip", "replace"}
_TEMPLATE_KEY_RE = re.compile(r"^tokenizer\.chat_template(?:$|\.)")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class DeriskError(ValueError):
    """Input or file problem that should be shown to the caller."""


@dataclass
class HeaderReuseTemplate:
    """Bulk tokenizer arrays from one GGUF file reused as a sparse layout template for siblings."""

    header: bytes
    data_start: int
    metadata_end: int
    tensor_info_end: int
    non_bulk_segments: list[tuple[int, int]]
    source_name: str
    bulk_key: str | None = None
    bulk_start: int | None = None
    bulk_end: int | None = None


class RemoteBudgetExceeded(gguf.GGUFError):
    """A bounded remote scan ran out of its metadata byte or time budget."""


class RemoteReadBudget:
    """Shared byte and time budget for the Range reads of one remote scan.

    The first file is read with the full budget. Once bytes or time run out, callers fall back to
    the Hub's GGUF metadata instead of letting a huge tokenizer vocabulary blow past the API timeout.
    """

    def __init__(self, max_bytes: int, deadline_seconds: float) -> None:
        self.remaining = max_bytes
        self.deadline = time.monotonic() + deadline_seconds
        self._lock = asyncio.Lock()

    async def fetch_range(
        self,
        model_id: str,
        path: str,
        start: int,
        end: int,
        token: str | None,
    ) -> hf_client.RangeResult | None:
        length = end - start + 1
        async with self._lock:
            remaining_time = self.deadline - time.monotonic()
            if remaining_time <= 0:
                raise RemoteBudgetExceeded("The remote metadata time budget was exhausted.")
            if length > self.remaining:
                raise RemoteBudgetExceeded("The remote metadata byte budget was exhausted.")
            self.remaining -= length
        timeout = max(0.25, remaining_time)
        try:
            return await asyncio.wait_for(
                hf_client.fetch_range(model_id, path, start, end, token),
                timeout=timeout,
            )
        except TimeoutError as exc:
            raise RemoteBudgetExceeded("The remote metadata time budget was exhausted.") from exc


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.get("severity", "info")), 5),
            int(f.get("line") or 0),
            str(f.get("category", "")),
            str(f.get("template_key", "")),
        ),
    )


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    unique: list[dict[str, Any]] = []
    for finding in _sort_findings(findings):
        identity = (
            finding.get("file"),
            finding.get("template_key"),
            finding.get("category"),
            str(finding.get("matched", "")).lower(),
            finding.get("conditional"),
            finding.get("line"),
            finding.get("offset"),
        )
        if identity in seen:
            continue
        seen.add(identity)
        unique.append(finding)
    return unique


def _template_keys(info: gguf.GGUFInfo) -> set[str]:
    keys: set[str] = set()
    for entry in info.kv_entries:
        if entry.key == "tokenizer.chat_templates" or _TEMPLATE_KEY_RE.match(entry.key):
            keys.add(entry.key)
    return keys


def _gguf_author(metadata: dict[str, Any]) -> str | None:
    for key in ("general.author", "general.organization", "general.creator", "general.maintainer"):
        value = metadata.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _base_models_from_gguf(metadata: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    count = metadata.get("general.base_model.count")
    indexes: list[int] = []
    if isinstance(count, int) and count > 0:
        indexes = list(range(min(count, 8)))
    else:
        for key in metadata:
            match = re.match(r"^general\.base_model\.(\d+)\.", key)
            if match:
                index = int(match.group(1))
                if index not in indexes:
                    indexes.append(index)
        indexes = sorted(indexes)[:8]
        if not indexes and any(key.startswith("general.base_model") for key in metadata):
            indexes = [-1]
    for index in indexes:
        prefix = "general.base_model" if index < 0 else f"general.base_model.{index}"
        organization = metadata.get(f"{prefix}.organization")
        name = metadata.get(f"{prefix}.name")
        url = metadata.get(f"{prefix}.repo_url") or metadata.get(f"{prefix}.url")
        raw: str | None = None
        if isinstance(url, str) and url.strip():
            raw = url.strip()
        elif (
            isinstance(organization, str) and organization.strip() and isinstance(name, str) and name.strip()
        ):
            raw = f"{organization.strip()}/{name.strip()}"
        elif isinstance(name, str) and name.strip():
            raw = name.strip()
        if raw:
            candidates.append(raw)
    return _normalize_candidates(candidates, None)


def _normalize_candidates(candidates: list[Any], exclude: str | None) -> list[str]:
    normalized: list[str] = []
    for raw in candidates:
        if not isinstance(raw, str) or not raw.strip():
            continue
        text = raw.strip()
        # Hub tags look like base_model:finetune:org/name or base_model:org/name.
        if text.startswith("base_model:"):
            text = text.split(":", 1)[1]
            while text.split(":", 1)[0] in {"finetune", "quantized", "adapter", "merge"}:
                text = text.split(":", 1)[1] if ":" in text else ""
        if not text or text.lower() in {"true", "false"}:
            continue
        try:
            model_id = hf_client.normalize_model_id(text)
        except ValueError:
            continue
        if exclude and model_id == exclude:
            continue
        if model_id not in normalized:
            normalized.append(model_id)
    return normalized


def _base_models_from_hub_info(info: dict[str, Any], model_id: str | None = None) -> list[str]:
    raw: list[Any] = []
    card = info.get("cardData")
    if isinstance(card, dict):
        raw.append(card.get("base_model"))
        raw.append(card.get("baseModel"))
    raw.append(info.get("base_model"))
    raw.append(info.get("baseModel"))
    tags = info.get("tags")
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.lower().startswith("base_model:"):
                raw.append(tag)
    expanded: list[Any] = []
    for item in raw:
        if isinstance(item, list):
            expanded.extend(item)
        elif isinstance(item, dict):
            expanded.append(item.get("id") or item.get("name") or item.get("modelId"))
        else:
            expanded.append(item)
    return _normalize_candidates(expanded, model_id)


async def resolve_official(
    *,
    repository: str | None,
    base_candidates: list[str],
    override_base: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Find the official tokenizer chat template(s) from a base model or the repository itself."""
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(role: str, model_id: str) -> None:
        if model_id in seen:
            return
        seen.add(model_id)
        candidates.append((role, model_id))

    if override_base:
        override = hf_client.normalize_model_id(override_base)
        add("override", override)
    for candidate in base_candidates:
        try:
            add("base_model", hf_client.normalize_model_id(candidate))
        except ValueError:
            continue
    if repository:
        try:
            normalized_repo = hf_client.normalize_model_id(repository)
        except ValueError:
            normalized_repo = repository
        add("model" if not candidates else "repository", normalized_repo)

    queried: list[dict[str, Any]] = []
    for role, candidate_id in candidates:
        result = await hf_client.fetch_tokenizer_templates(candidate_id, token)
        queried.append(
            {
                "model_id": candidate_id,
                "role": role,
                "found": bool(result.get("found")),
                "files": list(result.get("files") or []),
            }
        )
        if result.get("found"):
            return {
                **result,
                "role": role,
                "queried": queried,
                "repository": repository,
            }
    return {
        "model_id": None,
        "role": "unavailable",
        "repository": repository,
        "templates": [],
        "files": [],
        "found": False,
        "queried": queried,
    }


def template_comparison(embedded: list[dict[str, Any]], official: dict[str, Any] | None) -> dict[str, Any]:
    """Public wrapper used by tests and the API for template comparison."""
    return compare_templates(embedded, official)


def _metadata_summary(info: gguf.GGUFInfo) -> dict[str, Any]:
    metadata = info.metadata
    author = _gguf_author(metadata)
    organization = metadata.get("general.organization")
    return {
        "version": info.version,
        "tensor_count": info.tensor_count,
        "metadata_count": info.metadata_count,
        "alignment": info.alignment,
        "architecture": metadata.get("general.architecture"),
        "name": metadata.get("general.name"),
        "author": author,
        "organization": organization if isinstance(organization, str) else None,
        "license": metadata.get("general.license") or metadata.get("general.license.name"),
        "base_models": _base_models_from_gguf(metadata),
        "quant_types": sorted({tensor.type_name for tensor in info.tensors}),
        "complete": info.complete,
        "duplicate_keys": {key: len(values) for key, values in sorted(info.duplicate_keys.items())},
        "unknown_quant_types": list(info.unknown_quant_types),
        "parse_notes": list(info.parse_notes),
    }


def _duplicate_metadata_finding(info: gguf.GGUFInfo) -> dict[str, Any] | None:
    if not info.duplicate_keys:
        return None
    keys = sorted(info.duplicate_keys)
    listed = ", ".join(f"{key} (x{len(info.duplicate_keys[key])})" for key in keys[:8])
    return {
        "category": "duplicate_metadata_keys",
        "severity": "medium",
        "description": "The GGUF metadata repeats keys; duplicate values can hide a second template "
        "or override what a loader reads.",
        "snippet": listed,
        "line": 0,
        "node": "Metadata",
        "conditional": False,
        "rule": "duplicate_metadata_key",
        "matched": ", ".join(keys[:8]),
        "template_key": "gguf:metadata",
        "template_name": "metadata",
        "source": "metadata",
    }


def _template_result(key: str, name: str, text: str) -> dict[str, Any]:
    analysis = analyze_template(text, key=key, name=name)
    truncated = len(text) > MAX_TEMPLATE_TEXT
    return {
        "key": key,
        "name": name,
        "text": text[:MAX_TEMPLATE_TEXT],
        "text_truncated": truncated,
        "sha256": analysis["sha256"],
        "char_count": analysis["char_count"],
        "line_count": analysis["line_count"],
        "risk_score": analysis["risk_score"],
        "verdict": analysis["verdict"],
        "finding_count": analysis["finding_count"],
        "findings": analysis["findings"],
        "parse_errors": analysis["parse_errors"],
        "ast": analysis["ast"],
        "comparison": None,
    }


def _finalize_gguf_file(
    *,
    source_path: str,
    file_name: str,
    info: gguf.GGUFInfo,
    layout: dict[str, Any],
    remote: bool,
    sha256: str | None,
    official: dict[str, Any],
) -> dict[str, Any]:
    raw_templates = [{"key": item.key, "name": item.name, "text": item.text} for item in info.templates]
    template_results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for entry in info.templates:
        result = _template_result(entry.key, entry.name, entry.text)
        template_results.append(result)
        for finding in result["findings"]:
            enriched = dict(finding)
            enriched["source"] = "template"
            enriched["file"] = source_path
            enriched["template_key"] = entry.key
            enriched["template_name"] = entry.name
            all_findings.append(enriched)

    comparison = compare_templates(raw_templates, official)
    for result, item in zip(template_results, comparison.get("comparisons", []), strict=False):
        result["comparison"] = item

    for issue in list(layout.get("issues") or []):
        enriched = dict(issue)
        enriched["source"] = enriched.get("source", "layout")
        enriched["file"] = source_path
        enriched.setdefault("template_key", "gguf:layout")
        enriched.setdefault("template_name", "layout")
        all_findings.append(enriched)
    duplicate = _duplicate_metadata_finding(info)
    if duplicate is not None:
        duplicate["file"] = source_path
        all_findings.append(duplicate)

    all_findings = _dedupe_findings(all_findings)
    incomplete_reasons = list(layout.get("incomplete_reasons") or [])
    if not info.complete and not any(
        item.get("category") in {"truncated_weights", "unknown_quantization"} for item in incomplete_reasons
    ):
        incomplete_reasons.append(
            {
                "category": "incomplete_gguf",
                "message": "The GGUF layout is incomplete or its tensor end cannot be located.",
            }
        )
    if any(f.get("severity") == "critical" for f in all_findings):
        verdict = "MALICIOUS"
    elif any(f.get("severity") in {"high", "medium"} for f in all_findings):
        verdict = "SUSPICIOUS"
    elif incomplete_reasons:
        verdict = "INCOMPLETE"
    else:
        verdict = "CLEAN"
    risk_score = risk_from_findings(all_findings) if all_findings else 0
    notes = list(dict.fromkeys([*info.parse_notes, *(item["message"] for item in incomplete_reasons)]))
    summary_metadata = _metadata_summary(info)
    return {
        "path": source_path,
        "name": file_name,
        "format": "gguf",
        "size": info.file_size,
        "sha256": sha256,
        "remote": remote,
        "verdict": verdict,
        "risk_score": risk_score,
        "finding_count": len(all_findings),
        "findings": all_findings,
        "templates": template_results,
        "comparison": comparison,
        "layout": layout,
        "gguf": summary_metadata,
        "incomplete_reasons": incomplete_reasons,
        "notes": notes,
        "error": None,
    }


def _finalize_modelfile_file(
    *,
    source_path: str,
    file_name: str,
    text: str,
    size: int,
    remote: bool,
    sha256: str | None = None,
) -> dict[str, Any]:
    result = scan_modelfile(text)
    findings: list[dict[str, Any]] = []
    for finding in result.get("findings", []):
        enriched = dict(finding)
        enriched["source"] = "modelfile"
        enriched["file"] = source_path
        enriched.setdefault("template_key", "Modelfile")
        enriched.setdefault("template_name", "Modelfile")
        findings.append(enriched)
    findings = _dedupe_findings(findings)
    templates: list[dict[str, Any]] = []

    def add_block(
        key: Any,
        name: Any,
        text: Any,
        scan: dict[str, Any],
        line: Any,
        sha256: Any = None,
        text_truncated: bool = False,
        include_clean: bool = False,
    ) -> None:
        findings = list(scan.get("findings") or [])
        verdict = scan.get("verdict", "CLEAN")
        if not include_clean and not findings and verdict == "CLEAN":
            return
        templates.append(
            {
                "key": key,
                "name": name,
                "text": text or "",
                "text_truncated": bool(text_truncated),
                "sha256": sha256 or scan.get("sha256"),
                "char_count": scan.get("char_count"),
                "line_count": scan.get("line_count"),
                "risk_score": scan.get("risk_score", 0),
                "verdict": verdict,
                "finding_count": scan.get("finding_count", 0),
                "findings": findings,
                "parse_errors": [],
                "ast": None,
                "comparison": None,
                "line": line,
            }
        )

    for entry in result.get("templates", []):
        scan = entry.get("scan") or {}
        add_block(
            entry.get("key"),
            entry.get("name"),
            entry.get("text", ""),
            scan,
            entry.get("line"),
            entry.get("text_sha256"),
            bool(entry.get("text_truncated")),
            include_clean=True,
        )
    for entry in result.get("system_blocks", []):
        scan = entry.get("scan") or {}
        add_block(
            "Modelfile:SYSTEM",
            "system",
            entry.get("text", ""),
            scan,
            entry.get("line"),
            entry.get("text_sha256"),
        )
    for entry in result.get("messages", []):
        scan = entry.get("scan") or {}
        role = entry.get("role", "user")
        add_block(
            f"Modelfile:MESSAGE:{role}",
            f"message:{role}",
            entry.get("text", ""),
            scan,
            entry.get("line"),
        )
    verdict = result.get("verdict", "CLEAN")
    notes = [f"Line {err['line']}: {err['message']}" for err in result.get("parse_errors", [])]
    return {
        "path": source_path,
        "name": file_name,
        "format": "modelfile",
        "size": size,
        "sha256": sha256 or result.get("sha256"),
        "remote": remote,
        "verdict": verdict,
        "risk_score": result.get("risk_score", 0),
        "finding_count": len(findings),
        "findings": findings,
        "templates": templates,
        "comparison": None,
        "layout": None,
        "gguf": None,
        "modelfile": {
            "from": result.get("from"),
            "adapter": result.get("adapter"),
            "parameters": result.get("parameters", {}),
            "instruction_count": result.get("instruction_count", 0),
            "instruction_kinds": result.get("instruction_kinds", {}),
            "system_blocks": result.get("system_blocks", []),
            "messages": result.get("messages", []),
            "parse_errors": result.get("parse_errors", []),
        },
        "incomplete_reasons": [],
        "notes": notes,
        "error": None,
    }


def _error_file_result(
    source_path: str,
    file_name: str,
    message: str,
    *,
    remote: bool,
    size: int = 0,
) -> dict[str, Any]:
    return {
        "path": source_path,
        "name": file_name,
        "format": "unknown",
        "size": size,
        "sha256": None,
        "remote": remote,
        "verdict": "ERROR",
        "risk_score": 0,
        "finding_count": 0,
        "findings": [],
        "templates": [],
        "comparison": None,
        "layout": None,
        "gguf": None,
        "incomplete_reasons": [],
        "notes": [message],
        "error": message,
    }


def _aggregate_verdict(files: list[dict[str, Any]]) -> str:
    if not files:
        return "ERROR"
    verdicts = [str(item.get("verdict")) for item in files]
    if "MALICIOUS" in verdicts:
        return "MALICIOUS"
    if "SUSPICIOUS" in verdicts:
        return "SUSPICIOUS"
    if "ERROR" in verdicts:
        return "ERROR"
    if "INCOMPLETE" in verdicts:
        return "INCOMPLETE"
    return "CLEAN"


def _build_record(
    *,
    metadata: dict[str, Any],
    files: list[dict[str, Any]],
    verdict: str,
    kind: str,
    target: str,
) -> dict[str, Any]:
    malicious_templates: list[dict[str, Any]] = []
    for file_result in files:
        for template in file_result.get("templates") or []:
            if not template.get("findings"):
                continue
            if template.get("verdict") not in {"MALICIOUS", "SUSPICIOUS"}:
                continue
            categories = sorted({str(f.get("category", "")) for f in template.get("findings", [])})
            text = str(template.get("text") or "")
            malicious_templates.append(
                {
                    "file": file_result.get("name"),
                    "template_key": template.get("key"),
                    "template_name": template.get("name"),
                    "verdict": template.get("verdict"),
                    "risk_score": template.get("risk_score", 0),
                    "sha256": template.get("sha256"),
                    "categories": categories,
                    "finding_count": len(template.get("findings", [])),
                    "findings": template.get("findings", []),
                    "text": text[:MAX_RECORD_TEMPLATE_TEXT],
                    "text_truncated": len(text) > MAX_RECORD_TEMPLATE_TEXT
                    or bool(template.get("text_truncated")),
                }
            )
    gguf_author = None
    for file_result in files:
        gguf_meta = file_result.get("gguf") or {}
        if gguf_meta.get("author"):
            gguf_author = gguf_meta.get("author")
            break
    flagged_files = [
        file_result.get("name")
        for file_result in files
        if file_result.get("verdict") in {"MALICIOUS", "SUSPICIOUS"}
    ]
    return {
        "recorded_at": _now(),
        "model_id": metadata.get("model_id"),
        "target": target,
        "kind": kind,
        "verdict": verdict,
        "flagged": verdict in {"MALICIOUS", "SUSPICIOUS"},
        "malicious": verdict == "MALICIOUS",
        "suspicious": verdict == "SUSPICIOUS",
        "created_at": metadata.get("created_at"),
        "surfaced_at": metadata.get("surfaced_at"),
        "downloads": metadata.get("downloads"),
        "hub_author": metadata.get("hub_author"),
        "gguf_author": gguf_author,
        "malicious_templates": malicious_templates,
        "flagged_files": flagged_files,
        "finding_count": sum(int(f.get("finding_count") or 0) for f in files),
    }


def _summarize(files: list[dict[str, Any]]) -> dict[str, Any]:
    template_count = sum(len(file_result.get("templates") or []) for file_result in files)
    malicious_templates = sum(
        1
        for file_result in files
        for template in file_result.get("templates") or []
        if template.get("verdict") == "MALICIOUS"
    )
    suspicious_templates = sum(
        1
        for file_result in files
        for template in file_result.get("templates") or []
        if template.get("verdict") == "SUSPICIOUS"
    )
    formats = [str(item.get("format") or "") for item in files]
    return {
        "file_count": len(files),
        "gguf_count": formats.count("gguf"),
        "modelfile_count": formats.count("modelfile"),
        "safetensors_count": formats.count("safetensors"),
        "pickle_count": sum(1 for fmt in formats if fmt in {"pickle", "pickle_disguised", "torch_zip"}),
        "metadata_count": formats.count("metadata"),
        "history_count": formats.count("history"),
        "text_file_count": sum(1 for fmt in formats if fmt in {"text", "config", "script", "space_script"}),
        "error_count": sum(1 for item in files if item.get("verdict") == "ERROR"),
        "incomplete_count": sum(1 for item in files if item.get("verdict") == "INCOMPLETE"),
        "template_count": template_count,
        "malicious_templates": malicious_templates,
        "suspicious_templates": suspicious_templates,
        "finding_count": sum(int(item.get("finding_count") or 0) for item in files),
        "trailing_data_files": sum(
            1 for item in files if ((item.get("layout") or {}).get("trailing_data") or {}).get("present")
        ),
    }


def _assemble_scan(
    *,
    kind: str,
    target: str,
    model_id: str | None,
    metadata: dict[str, Any],
    files: list[dict[str, Any]],
    notes: list[str] | None = None,
    indicators: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    verdict = _aggregate_verdict(files)
    all_findings = _dedupe_findings(
        [
            dict(finding, file=file_result.get("name"))
            for file_result in files
            for finding in file_result.get("findings") or []
        ]
    )
    risk_score = risk_from_findings(all_findings) if all_findings else 0
    unique_indicators: list[dict[str, str]] = []
    seen_indicators: set[tuple[str, str]] = set()
    for indicator in indicators or []:
        key = (str(indicator.get("type", "")), str(indicator.get("value", "")).lower())
        if not key[1] or key in seen_indicators:
            continue
        seen_indicators.add(key)
        unique_indicators.append(indicator)
    unique_indicators.sort(key=lambda item: (item.get("type", ""), item.get("value", "").lower()))
    record = _build_record(
        metadata={**metadata, "model_id": model_id},
        files=files,
        verdict=verdict,
        kind=kind,
        target=target,
    )
    record["indicators"] = unique_indicators
    comparisons = [
        {"file": item.get("name"), **item["comparison"]} for item in files if item.get("comparison")
    ]
    summary = _summarize(files)
    summary["indicator_count"] = len(unique_indicators)
    return {
        "kind": kind,
        "target": target,
        "model_id": model_id,
        "scanned_at": _now(),
        "verdict": verdict,
        "risk_score": risk_score,
        "metadata": metadata,
        "summary": summary,
        "files": files,
        "comparison": comparisons[0] if comparisons else None,
        "comparisons": comparisons,
        "findings": all_findings,
        "indicators": unique_indicators,
        "record": record,
        "records": [record] if record["flagged"] else [],
        "notes": list(notes or []),
    }


async def scan_local_file(
    path: str | Path,
    *,
    base_model: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Scan one local GGUF file or Ollama Modelfile."""
    raw_path = str(path or "").strip()
    if not raw_path:
        raise DeriskError("Enter a path to a GGUF file or Ollama Modelfile.")
    file_path = Path(raw_path).expanduser()
    if not file_path.exists():
        raise FileNotFoundError(f"No file exists at '{raw_path}'.")
    if not file_path.is_file():
        raise DeriskError(f"'{raw_path}' is not a file.")
    size = file_path.stat().st_size
    with file_path.open("rb") as handle:
        head = handle.read(65536)
    is_gguf = head.startswith(gguf.GGUF_MAGIC) or file_path.suffix.lower() == ".gguf"
    if is_gguf:
        try:
            info = gguf.parse_gguf_path(file_path)
        except (gguf.GGUFError, gguf.GGUFTruncatedError, OSError, struct.error) as exc:
            file_result = _error_file_result(
                str(file_path), file_path.name, str(exc), remote=False, size=size
            )
            metadata = {
                "model_id": None,
                "hub_author": None,
                "created_at": None,
                "surfaced_at": None,
                "downloads": None,
                "likes": None,
                "base_models": [],
                "target_path": str(file_path),
            }
            return _assemble_scan(
                kind="local",
                target=str(file_path),
                model_id=None,
                metadata=metadata,
                files=[file_result],
                notes=[str(exc)],
            )
        layout = analyze_local_layout(file_path, info)
        base_candidates = _base_models_from_gguf(info.metadata)
        official = await resolve_official(
            repository=None,
            base_candidates=base_candidates,
            override_base=base_model,
            token=token,
        )
        file_result = _finalize_gguf_file(
            source_path=str(file_path),
            file_name=file_path.name,
            info=info,
            layout=layout,
            remote=False,
            sha256=None,
            official=official,
        )
        metadata = {
            "model_id": None,
            "hub_author": None,
            "created_at": None,
            "surfaced_at": None,
            "downloads": None,
            "likes": None,
            "base_models": base_candidates,
            "target_path": str(file_path),
        }
        return _assemble_scan(
            kind="local",
            target=str(file_path),
            model_id=None,
            metadata=metadata,
            files=[file_result],
        )
    if is_modelfile_name(file_path.name) or looks_like_modelfile(head):
        with file_path.open("rb") as handle:
            raw = handle.read(MAX_LOCAL_MODELFILE_BYTES + 1)
        notes: list[str] = []
        if len(raw) > MAX_LOCAL_MODELFILE_BYTES:
            raw = raw[:MAX_LOCAL_MODELFILE_BYTES]
            notes.append("The Modelfile was truncated at 2 MB for scanning.")
        text = raw.decode("utf-8", errors="replace")
        file_result = _finalize_modelfile_file(
            source_path=str(file_path),
            file_name=file_path.name,
            text=text,
            size=size,
            remote=False,
        )
        metadata = {
            "model_id": None,
            "hub_author": None,
            "created_at": None,
            "surfaced_at": None,
            "downloads": None,
            "likes": None,
            "base_models": [],
            "target_path": str(file_path),
        }
        return _assemble_scan(
            kind="local",
            target=str(file_path),
            model_id=None,
            metadata=metadata,
            files=[file_result],
            notes=notes,
        )
    raise DeriskError("The file is neither a GGUF file nor an Ollama Modelfile.")


def _build_reuse_template(
    info: gguf.GGUFInfo,
    prefix: bytes,
    source_name: str,
) -> HeaderReuseTemplate | None:
    """Remember bulk tokenizer arrays so sibling quantizations need only tiny range reads."""
    if len(prefix) < info.data_start:
        return None
    header = bytes(prefix[: info.data_start])
    bulk: list[tuple[int, int]] = []
    for entry in info.kv_entries:
        if (
            entry.key.startswith("tokenizer.ggml.")
            and entry.value_type == 9
            and entry.end <= len(header)
            and entry.end - entry.start >= REMOTE_REUSE_MIN_BULK
        ):
            bulk.append((entry.start, entry.end))
    if not bulk:
        return None
    bulk.sort()
    merged: list[tuple[int, int]] = []
    for start, end in bulk:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    segments: list[tuple[int, int]] = []
    saved = 0
    position = 0
    for start, end in merged:
        if start > position:
            segments.append((position, start))
        saved += end - start
        position = max(position, end)
    if position < len(header):
        segments.append((position, len(header)))
    nonbulk_total = sum(end - start for start, end in segments)
    if saved < REMOTE_REUSE_MIN_BULK or nonbulk_total > REMOTE_REUSE_MAX_NONBULK:
        return None
    bulk_key = None
    bulk_start = None
    bulk_end = None
    if len(merged) == 1:
        bulk_start, bulk_end = merged[0]
        for entry in info.kv_entries:
            if entry.start == bulk_start and entry.key.startswith("tokenizer.ggml."):
                bulk_key = entry.key
                break
    return HeaderReuseTemplate(
        header=header,
        data_start=info.data_start,
        metadata_end=info.metadata_end,
        tensor_info_end=info.tensor_info_end,
        non_bulk_segments=segments,
        source_name=source_name,
        bulk_key=bulk_key,
        bulk_start=bulk_start,
        bulk_end=bulk_end,
    )


def _note_reuse(info: gguf.GGUFInfo, template: HeaderReuseTemplate, source_name: str, shifted: bool) -> None:
    how = "with the same offsets" if not shifted else "after mapping their shifted offset"
    info.parse_notes = [
        *info.parse_notes,
        f"Bulk tokenizer arrays were reused from {template.source_name} {how}; every other metadata "
        f"byte and the tensor directory were read from {source_name}.",
    ]


async def _try_reuse_exact(
    template: HeaderReuseTemplate,
    read_range: Any,
    total: int,
    probe: bytes,
    source_name: str,
) -> tuple[gguf.GGUFInfo, bytes, int] | None:
    if total < template.data_start:
        return None
    synthetic = bytearray(template.header)
    for start, end in template.non_bulk_segments:
        length = end - start
        if end <= len(probe):
            chunk = probe[start:end]
        else:
            if start < len(probe):
                head = probe[start : min(end, len(probe))]
                fetch_start = len(probe)
            else:
                head = b""
                fetch_start = start
            response = await read_range(fetch_start, end - 1)
            if response is None or len(response.data) != end - fetch_start:
                return None
            chunk = head + response.data
        if len(chunk) != length:
            return None
        synthetic[start:end] = chunk
    try:
        info = gguf.parse_gguf_bytes(bytes(synthetic), file_size=total, allow_partial=True)
    except (gguf.GGUFError, gguf.GGUFTruncatedError):
        return None
    if (
        info.metadata_end != template.metadata_end
        or info.tensor_info_end != template.tensor_info_end
        or info.data_start != template.data_start
    ):
        return None
    _note_reuse(info, template, source_name, shifted=False)
    return info, bytes(synthetic), total


async def _try_reuse_shifted(
    template: HeaderReuseTemplate,
    read_range: Any,
    total: int,
    probe: bytes,
    source_name: str,
) -> tuple[gguf.GGUFInfo, bytes, int] | None:
    if (
        template.bulk_key is None
        or template.bulk_start is None
        or template.bulk_end is None
        or template.bulk_key.encode("utf-8") not in probe[: min(len(probe), template.bulk_start + 4096)]
    ):
        return None
    target_start = gguf.find_metadata_entry_start(probe, template.bulk_key)
    if target_start is None or target_start == template.bulk_start:
        return None
    bulk_len = template.bulk_end - template.bulk_start
    suffix_start = target_start + bulk_len
    if suffix_start >= total:
        return None
    tail_len = template.data_start - template.bulk_end
    fetch_len = min(total - suffix_start, max(tail_len + 128 * 1024, 64 * 1024))
    suffix = await read_range(suffix_start, suffix_start + fetch_len - 1)
    if suffix is None or len(suffix.data) != fetch_len:
        return None
    synthetic = bytearray(probe[:target_start])
    synthetic.extend(template.header[template.bulk_start : template.bulk_end])
    synthetic.extend(suffix.data)
    try:
        info = gguf.parse_gguf_bytes(bytes(synthetic), file_size=total, allow_partial=True)
    except (gguf.GGUFError, gguf.GGUFTruncatedError):
        return None
    if (
        info.metadata_end < suffix_start
        or info.metadata_end > len(synthetic)
        or info.tensor_info_end > len(synthetic)
        or info.data_start > total
    ):
        return None
    needed_header = min(info.data_start, total)
    if len(synthetic) < needed_header:
        extra = await read_range(len(synthetic), needed_header - 1)
        if extra is None or len(extra.data) != needed_header - len(synthetic):
            return None
        synthetic.extend(extra.data)
    if len(synthetic) < info.data_start:
        return None
    _note_reuse(info, template, source_name, shifted=True)
    return info, bytes(synthetic[: info.data_start]), total


async def _try_reuse_header(
    template: HeaderReuseTemplate,
    read_range: Any,
    total: int,
    probe: bytes,
    source_name: str,
) -> tuple[gguf.GGUFInfo, bytes, int] | None:
    result = await _try_reuse_exact(template, read_range, total, probe, source_name)
    if result is not None:
        return result
    return await _try_reuse_shifted(template, read_range, total, probe, source_name)


async def _read_range_bytes(read_range: Any, start: int, end: int) -> bytes:
    """Fetch an inclusive range, splitting multi-megabyte header reads across parallel requests."""
    length = end - start + 1
    if length <= 0:
        return b""
    if length < 1024 * 1024:
        response = await read_range(start, end)
        if response is None or len(response.data) != length:
            raise gguf.GGUFError("The GGUF header could not be read from Hugging Face.")
        return response.data
    pieces = max(2, min(4, (length + 1024 * 1024 - 1) // (1024 * 1024)))
    span = (length + pieces - 1) // pieces

    async def read_piece(piece_start: int, piece_end: int) -> bytes:
        response = await read_range(piece_start, piece_end)
        if response is None or len(response.data) != piece_end - piece_start + 1:
            raise gguf.GGUFError("The GGUF header could not be read from Hugging Face.")
        return response.data

    starts = [start + index * span for index in range(pieces) if start + index * span <= end]
    parts = await asyncio.gather(
        *(read_piece(piece_start, min(end, piece_start + span - 1)) for piece_start in starts)
    )
    return b"".join(parts)


async def _fetch_remote_header(
    model_id: str,
    path: str,
    size_hint: int | None,
    token: str | None,
    *,
    budget: RemoteReadBudget | None = None,
    header_limit: int = REMOTE_HEADER_MAX,
    reuse: HeaderReuseTemplate | None = None,
) -> tuple[gguf.GGUFInfo, bytes, int]:
    async def read_range(start: int, end: int) -> hf_client.RangeResult | None:
        if budget is not None:
            return await budget.fetch_range(model_id, path, start, end, token)
        return await hf_client.fetch_range(model_id, path, start, end, token)

    probe_size = REMOTE_REUSE_PROBE if reuse is not None else REMOTE_HEADER_CHUNK
    first_len = min(size_hint, probe_size, header_limit) if size_hint else min(probe_size, header_limit)
    if first_len <= 0:
        raise gguf.GGUFError("The GGUF file is empty.")
    response = await read_range(0, first_len - 1)
    if response is None or response.status == 416:
        raise gguf.GGUFError("The GGUF file could not be read from Hugging Face.")
    if not response.data:
        raise gguf.GGUFError("The GGUF file is empty or unreadable.")
    prefix = bytearray(response.data)
    total = response.total if response.total is not None else size_hint
    if total is None:
        raise gguf.GGUFError("The size of the GGUF file could not be determined.")
    total = int(total)
    if total <= 0:
        raise gguf.GGUFError("The GGUF file is empty.")
    info: gguf.GGUFInfo | None = None
    reuse_tried = False
    for _ in range(24):
        try:
            info = gguf.parse_gguf_bytes(bytes(prefix), file_size=total, allow_partial=True)
            break
        except gguf.GGUFTruncatedError as exc:
            if reuse is not None and not reuse_tried:
                reuse_tried = True
                reused = await _try_reuse_header(reuse, read_range, total, bytes(prefix), path)
                if reused is not None:
                    return reused
            if len(prefix) >= total:
                raise gguf.GGUFError("The GGUF header is truncated at the end of the file.") from exc
            if exc.needed > header_limit:
                raise RemoteBudgetExceeded(
                    f"The GGUF metadata needs at least {exc.needed:,} bytes, above the "
                    f"{header_limit:,}-byte remote scan limit."
                ) from exc
            step = min(len(prefix) * 4, 4 * 1024 * 1024)
            target = min(
                total,
                header_limit,
                max(exc.needed + 1024, len(prefix) + max(4096, step)),
            )
            if target <= len(prefix):
                raise RemoteBudgetExceeded(
                    f"The GGUF metadata exceeds the {header_limit:,}-byte remote scan limit."
                ) from exc
            chunk_data = await _read_range_bytes(read_range, len(prefix), target - 1)
            prefix.extend(chunk_data)
    if info is None:
        raise gguf.GGUFError("The GGUF header could not be parsed within the bounded read.")
    needed_header = min(info.data_start, total)
    if len(prefix) < needed_header:
        if needed_header > header_limit:
            raise RemoteBudgetExceeded(
                f"The GGUF header needs {needed_header:,} bytes, above the "
                f"{header_limit:,}-byte remote scan limit."
            )
        prefix.extend(await _read_range_bytes(read_range, len(prefix), needed_header - 1))
    return info, bytes(prefix), total


async def _fetch_remote_tail(
    model_id: str,
    path: str,
    total: int,
    prefix: bytes,
    token: str | None,
    *,
    budget: RemoteReadBudget | None = None,
) -> tuple[bytes, int]:
    tail_len = min(total, TAIL_SCAN_BYTES)
    tail_start = total - tail_len
    if total <= len(prefix):
        return prefix[tail_start:total], tail_start
    if budget is not None:
        response = await budget.fetch_range(model_id, path, tail_start, total - 1, token)
    else:
        response = await hf_client.fetch_range(model_id, path, tail_start, total - 1, token)
    if response is None or len(response.data) != tail_len:
        raise gguf.GGUFError("The end of the GGUF file could not be read from Hugging Face.")
    return response.data, tail_start


async def _fetch_remote_sample(
    model_id: str,
    path: str,
    total: int,
    start: int,
    length: int,
    prefix: bytes,
    tail: bytes,
    tail_start: int,
    token: str | None,
    *,
    budget: RemoteReadBudget | None = None,
) -> bytes:
    if length <= 0 or start >= total:
        return b""
    end = min(total, start + length)
    if end <= len(prefix):
        return prefix[start:end]
    if tail and start >= tail_start and end <= tail_start + len(tail):
        return tail[start - tail_start : end - tail_start]
    if budget is not None:
        response = await budget.fetch_range(model_id, path, start, end - 1, token)
    else:
        response = await hf_client.fetch_range(model_id, path, start, end - 1, token)
    if response is None:
        raise gguf.GGUFError("Trailing data sample could not be read from Hugging Face.")
    return response.data[: end - start]


def _tree_entry_size(entry: dict[str, Any]) -> int | None:
    lfs = entry.get("lfs")
    for value in (entry.get("size"), lfs.get("size") if isinstance(lfs, dict) else None):
        if isinstance(value, int) and value >= 0:
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def _tree_entry_sha(entry: dict[str, Any]) -> str | None:
    lfs = entry.get("lfs")
    candidates = [
        lfs.get("sha256") if isinstance(lfs, dict) else None,
        lfs.get("oid") if isinstance(lfs, dict) else None,
        entry.get("sha256"),
        entry.get("oid"),
    ]
    for value in candidates:
        if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value):
            return value.lower()
    return None


async def _prepare_remote_gguf(
    model_id: str,
    entry: dict[str, Any],
    token: str | None,
    *,
    budget: RemoteReadBudget | None = None,
    reuse: HeaderReuseTemplate | None = None,
    build_reuse: bool = False,
) -> dict[str, Any]:
    path = str(entry.get("path") or "")
    name = path.rsplit("/", 1)[-1]
    size_hint = _tree_entry_size(entry)
    sha256 = _tree_entry_sha(entry)
    try:
        info, prefix, total = await _fetch_remote_header(
            model_id,
            path,
            size_hint,
            token,
            budget=budget,
            header_limit=REMOTE_SCAN_HEADER_LIMIT,
            reuse=reuse,
        )
    except RemoteBudgetExceeded as exc:
        return {
            "ok": False,
            "budget_exceeded": True,
            "path": path,
            "name": name,
            "entry": entry,
            "size": size_hint or 0,
            "sha256": sha256,
            "error": str(exc),
        }
    except gguf.GGUFError as exc:
        return {
            "ok": False,
            "path": path,
            "name": name,
            "entry": entry,
            "size": size_hint or 0,
            "sha256": sha256,
            "error": str(exc),
        }
    budget_limited = False
    tail = b""
    tail_start = total
    trailing_first = b""
    try:
        tail, tail_start = await _fetch_remote_tail(model_id, path, total, prefix, token, budget=budget)
        if total > info.weights_end >= info.data_start:
            trailing_first = await _fetch_remote_sample(
                model_id,
                path,
                total,
                info.weights_end,
                REMOTE_TRAILING_SAMPLE,
                prefix,
                tail,
                tail_start,
                token,
                budget=budget,
            )
    except RemoteBudgetExceeded:
        budget_limited = True
        tail = b""
        tail_start = total
        trailing_first = b""
    reuse_template = _build_reuse_template(info, prefix, name) if build_reuse else None
    padding_start = info.tensor_info_end
    padding_end = min(info.data_start, len(prefix))
    padding_bytes = prefix[padding_start:padding_end] if padding_end > padding_start else b""
    return {
        "ok": True,
        "path": path,
        "name": name,
        "entry": entry,
        "info": info,
        "padding_bytes": padding_bytes,
        "prefix_length": len(prefix),
        "reuse_template": reuse_template,
        "file_size": total,
        "sha256": sha256,
        "tail": tail,
        "tail_start": tail_start,
        "trailing_first": trailing_first,
        "budget_limited": budget_limited,
    }


def _hub_gguf_templates(hub_info: dict[str, Any]) -> list[dict[str, str]]:
    gguf_info = hub_info.get("gguf")
    value = gguf_info.get("chat_template") if isinstance(gguf_info, dict) else None
    templates: list[dict[str, str]] = []

    def add(name: str, text: Any) -> None:
        if not isinstance(text, str) or not text.strip():
            return
        cleaned_name = name.strip() or "default"
        if any(item["name"] == cleaned_name for item in templates):
            return
        key = (
            "tokenizer.chat_template"
            if cleaned_name == "default"
            else f"tokenizer.chat_template.{cleaned_name}"
        )
        templates.append({"key": key, "name": cleaned_name, "text": text})

    if isinstance(value, str):
        add("default", value)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                add("default" if index == 0 else f"template_{index + 1}", item)
            elif isinstance(item, dict):
                fallback_name = "default" if index == 0 else f"template_{index + 1}"
                add(
                    str(item.get("name") or fallback_name),
                    item.get("template", item.get("chat_template")),
                )
    elif isinstance(value, dict):
        if isinstance(value.get("template"), str):
            add(str(value.get("name") or "default"), value.get("template"))
        else:
            for name, item in value.items():
                if isinstance(item, str):
                    add(str(name), item)
    return templates


def _finalize_skipped_remote_gguf(
    item: dict[str, Any],
    hub_info: dict[str, Any],
    official: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    raw_templates = _hub_gguf_templates(hub_info)
    template_results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for template in raw_templates:
        result = _template_result(template["key"], template["name"], template["text"])
        template_results.append(result)
        for finding in result["findings"]:
            enriched = dict(finding)
            enriched["source"] = "template"
            enriched["file"] = item["path"]
            enriched["template_key"] = template["key"]
            enriched["template_name"] = template["name"]
            all_findings.append(enriched)
    comparison = compare_templates(raw_templates, official)
    for result, comp in zip(template_results, comparison.get("comparisons", []), strict=False):
        result["comparison"] = comp
    all_findings = _dedupe_findings(all_findings)
    message = (
        f"{reason} The embedded template(s) were scanned from Hugging Face GGUF metadata when "
        "available; the GGUF tensor layout and trailing data were not verified."
    )
    incomplete_reasons = [
        {
            "category": "remote_header_budget_exceeded",
            "message": message,
        }
    ]
    if any(finding.get("severity") == "critical" for finding in all_findings):
        verdict = "MALICIOUS"
    elif any(finding.get("severity") in {"high", "medium"} for finding in all_findings):
        verdict = "SUSPICIOUS"
    else:
        verdict = "INCOMPLETE"
    hub_gguf = hub_info.get("gguf") if isinstance(hub_info.get("gguf"), dict) else {}
    layout = {
        "remote": True,
        "remote_weights_scanned": False,
        "header_scanned": False,
        "version": None,
        "alignment": None,
        "header_end": None,
        "metadata_end": None,
        "tensor_info_end": None,
        "data_start": None,
        "weights_end": None,
        "weight_bytes": None,
        "file_size": int(item.get("size") or 0),
        "trailing_bytes": None,
        "alignment_padding": {
            "start": None,
            "end": None,
            "length": None,
            "scanned_bytes": 0,
            "nonzero_bytes": None,
            "sha256": None,
            "preview": "",
            "signatures": [],
            "scanned": False,
        },
        "inter_tensor_gaps": {
            "count": None,
            "total_bytes": None,
            "nonzero_bytes": None,
            "gaps": [],
            "scanned": False,
            "signatures": [],
        },
        "trailing_data": {
            "present": None,
            "start": None,
            "length": None,
            "complete": False,
            "sampled": False,
            "scanned_bytes": 0,
            "nonzero_bytes": None,
            "sha256": None,
            "preview": "",
            "signatures": [],
        },
        "issues": [],
        "incomplete_reasons": incomplete_reasons,
    }
    gguf_summary = {
        "version": None,
        "tensor_count": None,
        "metadata_count": None,
        "alignment": None,
        "architecture": hub_gguf.get("architecture") if isinstance(hub_gguf, dict) else None,
        "name": None,
        "author": None,
        "organization": None,
        "license": None,
        "base_models": [],
        "quant_types": [],
        "complete": False,
        "duplicate_keys": {},
        "unknown_quant_types": [],
        "parse_notes": [message],
    }
    return {
        "path": item["path"],
        "name": item["name"],
        "format": "gguf",
        "size": int(item.get("size") or 0),
        "sha256": item.get("sha256"),
        "remote": True,
        "verdict": verdict,
        "risk_score": risk_from_findings(all_findings) if all_findings else 0,
        "finding_count": len(all_findings),
        "findings": all_findings,
        "templates": template_results,
        "comparison": comparison,
        "layout": layout,
        "gguf": gguf_summary,
        "incomplete_reasons": incomplete_reasons,
        "notes": [message],
        "error": None,
    }


def _remote_model_metadata(info: dict[str, Any], model_id: str) -> dict[str, Any]:
    author = info.get("author") or (model_id.split("/")[0] if "/" in model_id else None)
    tags = info.get("tags")
    created = info.get("createdAt") or info.get("created_at")
    modified = info.get("lastModified") or info.get("last_modified")
    return {
        "model_id": model_id,
        "hub_url": hf_client.public_model_url(model_id),
        "hub_author": author,
        "created_at": created,
        "last_modified": modified,
        "surfaced_at": created or modified,
        "downloads": int(info.get("downloads") or 0),
        "likes": int(info.get("likes") or 0),
        "pipeline_tag": info.get("pipeline_tag"),
        "library_name": info.get("library_name"),
        "tags": [tag for tag in (tags if isinstance(tags, list) else []) if isinstance(tag, str)][
            :MAX_TREE_TAGS
        ],
        "gated": info.get("gated"),
        "private": bool(info.get("private")),
        "sha": info.get("sha"),
        "base_models": _base_models_from_hub_info(info, model_id),
    }


async def scan_huggingface_model(
    model: str,
    *,
    base_model: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Scan GGUF files, Modelfiles, model artifacts, metadata, history and linked Spaces."""
    model_id = hf_client.normalize_model_id(model)
    info = await hf_client.fetch_model_info(model_id, token)
    tree = await hf_client.fetch_file_tree(model_id, token)
    entries = [item for item in (tree or []) if isinstance(item, dict)]
    gguf_entries = [
        item
        for item in entries
        if str(item.get("path") or "").lower().endswith(".gguf") and item.get("type", "file") == "file"
    ]
    modelfile_entries = [
        item
        for item in entries
        if is_modelfile_name(str(item.get("path") or "")) and item.get("type", "file") == "file"
    ]
    gguf_entries.sort(key=lambda item: str(item.get("path") or ""))
    modelfile_entries.sort(key=lambda item: str(item.get("path") or ""))
    skipped_gguf = max(0, len(gguf_entries) - MAX_REMOTE_GGUF_FILES)
    skipped_modelfiles = max(0, len(modelfile_entries) - MAX_REMOTE_MODELFILES)
    gguf_entries = gguf_entries[:MAX_REMOTE_GGUF_FILES]
    modelfile_entries = modelfile_entries[:MAX_REMOTE_MODELFILES]
    repo_task = asyncio.create_task(analyze_repository(model_id, info, entries, token))
    budget = RemoteReadBudget(REMOTE_SCAN_BYTE_BUDGET, REMOTE_SCAN_DEADLINE_SECONDS)
    prepared: list[dict[str, Any]] = []
    if gguf_entries:
        # Parse the first file fully. Its bulk tokenizer arrays become a sparse reuse template so
        # sibling quantizations only need their changed metadata/tensor-directory bytes read.
        first = await _prepare_remote_gguf(
            model_id,
            gguf_entries[0],
            token,
            budget=budget,
            build_reuse=True,
        )
        reuse_template: HeaderReuseTemplate | None = None
        if first.get("ok"):
            reuse_template = first.pop("reuse_template", None)
        else:
            first.pop("reuse_template", None)
        prepared.append(first)
        remaining_entries = gguf_entries[1:]
        if remaining_entries:
            semaphore = asyncio.Semaphore(4)

            async def prepare_remaining(entry: dict[str, Any]) -> dict[str, Any]:
                async with semaphore:
                    return await _prepare_remote_gguf(
                        model_id,
                        entry,
                        token,
                        budget=budget,
                        reuse=reuse_template,
                    )

            prepared.extend(await asyncio.gather(*(prepare_remaining(entry) for entry in remaining_entries)))

    base_candidates: list[str] = _base_models_from_hub_info(info, model_id)
    for item in prepared:
        if item.get("ok"):
            for candidate in _base_models_from_gguf(item["info"].metadata):
                if candidate not in base_candidates and candidate != model_id:
                    base_candidates.append(candidate)
    if gguf_entries:
        official = await resolve_official(
            repository=model_id,
            base_candidates=base_candidates,
            override_base=base_model,
            token=token,
        )
    else:
        official = {
            "model_id": None,
            "role": "unavailable",
            "repository": model_id,
            "templates": [],
            "files": [],
            "found": False,
            "queried": [],
        }

    files: list[dict[str, Any]] = []
    skipped_headers = 0
    for item in prepared:
        if item.get("budget_exceeded"):
            skipped_headers += 1
            files.append(
                _finalize_skipped_remote_gguf(
                    item,
                    info,
                    official,
                    str(item.get("error") or "The remote metadata read budget was exhausted."),
                )
            )
            continue
        if not item.get("ok"):
            files.append(
                _error_file_result(
                    item["path"],
                    item["name"],
                    str(item.get("error", "Unreadable GGUF file")),
                    remote=True,
                    size=int(item.get("size") or 0),
                )
            )
            continue
        info_gguf: gguf.GGUFInfo = item["info"]
        layout = analyze_remote_layout(
            info_gguf,
            padding_bytes=item.get("padding_bytes", b""),
            prefix_length=item.get("prefix_length", 0),
            tail=item["tail"],
            trailing_first=item["trailing_first"],
            tail_start=item["tail_start"],
        )
        if item.get("budget_limited"):
            layout.setdefault("incomplete_reasons", []).append(
                {
                    "category": "remote_tail_budget_exceeded",
                    "message": "The end-of-file sample could not be read within the remote scan budget; "
                    "trailing data was not fully verified.",
                }
            )
        files.append(
            _finalize_gguf_file(
                source_path=item["path"],
                file_name=item["name"],
                info=info_gguf,
                layout=layout,
                remote=True,
                sha256=item.get("sha256"),
                official=official,
            )
        )

    for entry in modelfile_entries:
        path = str(entry.get("path") or "")
        name = path.rsplit("/", 1)[-1]
        text = await hf_client.fetch_modelfile_text(model_id, path, token)
        if text is None:
            files.append(
                _error_file_result(
                    path, name, "The Modelfile could not be read from Hugging Face.", remote=True
                )
            )
            continue
        files.append(
            _finalize_modelfile_file(
                source_path=path,
                file_name=name,
                text=text,
                size=_tree_entry_size(entry) or len(text.encode("utf-8")),
                remote=True,
                sha256=_tree_entry_sha(entry),
            )
        )

    repository: dict[str, Any]
    try:
        repository = await repo_task
    except Exception as exc:  # repository enrichment must never discard GGUF findings
        repository = {
            "files": [],
            "indicators": [],
            "notes": [f"Repository analysis could not be completed ({exc.__class__.__name__})."],
        }
    files.extend(repository.get("files") or [])
    indicators = list(repository.get("indicators") or [])

    metadata = _remote_model_metadata(info, model_id)
    notes: list[str] = list(repository.get("notes") or [])
    if skipped_gguf:
        notes.append(f"{skipped_gguf} further GGUF file(s) were not scanned (limit {MAX_REMOTE_GGUF_FILES}).")
    if skipped_modelfiles:
        notes.append(
            f"{skipped_modelfiles} further Modelfile(s) were not scanned (limit {MAX_REMOTE_MODELFILES})."
        )
    if skipped_headers:
        notes.append(
            f"{skipped_headers} GGUF file(s) exceeded the bounded remote metadata read budget; their "
            "templates were scanned from Hugging Face GGUF metadata when available and their tensor "
            "layout/trailing data were not verified."
        )
    if any(file_result.get("format") == "gguf" and file_result.get("remote") for file_result in files):
        notes.append(
            "Remote GGUF scans read only the GGUF header/metadata and bounded end-of-file samples; weight "
            "payloads are not downloaded, so an otherwise clean GGUF result is INCOMPLETE."
        )
    elif any(file_result.get("remote") for file_result in files):
        notes.append(
            "Remote repository analysis uses bounded text/header reads and never downloads model weight "
            "payloads."
        )
    return _assemble_scan(
        kind="hf",
        target=model_id,
        model_id=model_id,
        metadata=metadata,
        files=files,
        notes=notes,
        indicators=indicators,
    )


def _batch_error_scan(model_input: str, message: str) -> dict[str, Any]:
    now = _now()
    metadata = {
        "model_id": None,
        "hub_author": None,
        "created_at": None,
        "surfaced_at": None,
        "downloads": None,
        "likes": None,
        "base_models": [],
    }
    record = {
        "recorded_at": now,
        "model_id": None,
        "target": model_input,
        "kind": "hf",
        "verdict": "ERROR",
        "flagged": False,
        "malicious": False,
        "suspicious": False,
        "created_at": None,
        "surfaced_at": None,
        "downloads": None,
        "hub_author": None,
        "gguf_author": None,
        "malicious_templates": [],
        "flagged_files": [],
        "finding_count": 0,
    }
    return {
        "kind": "hf",
        "target": model_input,
        "model_id": None,
        "scanned_at": now,
        "verdict": "ERROR",
        "risk_score": 0,
        "metadata": metadata,
        "summary": _summarize([]),
        "files": [],
        "comparison": None,
        "comparisons": [],
        "findings": [],
        "record": record,
        "records": [],
        "notes": [],
        "error": message,
    }


def parse_model_list(raw: str | list[str]) -> list[str]:
    """Split comma/newline/semicolon separated model ids and de-duplicate while preserving order."""
    items: list[str] = []
    source = [raw] if isinstance(raw, str) else list(raw)
    for chunk in source:
        for part in re.split(r"[\s,;]+", str(chunk or "").strip()):
            value = part.strip()
            if value and value not in items:
                items.append(value)
    return items


async def scan_huggingface_batch(
    models: str | list[str],
    *,
    base_model: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Scan several Hugging Face models in one request, never failing the whole batch on one model."""
    raw_models = parse_model_list(models)
    if not raw_models:
        raise DeriskError("Provide at least one Hugging Face model id.")
    if len(raw_models) > MAX_BATCH_MODELS:
        raise DeriskError(f"Scan at most {MAX_BATCH_MODELS} models per batch.")
    scans: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    verdict_counts: dict[str, int] = {}
    for raw in raw_models:
        try:
            scan = await scan_huggingface_model(raw, base_model=base_model, token=token)
        except hf_client.HubError as exc:
            scan = _batch_error_scan(raw, str(exc))
        except (DeriskError, ValueError) as exc:
            scan = _batch_error_scan(raw, str(exc))
        scans.append(scan)
        verdict = str(scan.get("verdict", "ERROR"))
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        records.extend(scan.get("records") or [])
    return {
        "scanned_at": _now(),
        "requested": len(raw_models),
        "count": len(scans),
        "summary": {
            "verdicts": verdict_counts,
            "malicious": verdict_counts.get("MALICIOUS", 0),
            "suspicious": verdict_counts.get("SUSPICIOUS", 0),
            "incomplete": verdict_counts.get("INCOMPLETE", 0),
            "clean": verdict_counts.get("CLEAN", 0),
            "error": verdict_counts.get("ERROR", 0),
            "flagged_records": len(records),
        },
        "scans": scans,
        "records": records,
    }


# ---------------------------------------------------------------------------
# Clean-copy generation
# ---------------------------------------------------------------------------


def _template_entries_from_official(official: dict[str, Any] | None) -> list[tuple[str, str]]:
    templates = list((official or {}).get("templates") or [])
    if not templates:
        return []
    default = next((item for item in templates if item.get("name") == "default"), templates[0])
    entries: list[tuple[str, str]] = [("tokenizer.chat_template", str(default.get("text") or ""))]
    for item in templates:
        if item is default:
            continue
        name = _SAFE_NAME_RE.sub("_", str(item.get("name") or "")).strip("._-")
        if not name or name == "default":
            continue
        entries.append((f"tokenizer.chat_template.{name}", str(item.get("text") or "")))
    return [(key, value) for key, value in entries if value]


def clean_copy_options(
    info: gguf.GGUFInfo,
    *,
    action: str = "keep",
    template_text: str | None = None,
    official: dict[str, Any] | None = None,
) -> tuple[set[str], list[tuple[str, str]], dict[str, Any]]:
    """Return ``(remove_keys, added_entries, option_summary)`` for a clean-copy rebuild."""
    normalized = (action or "keep").strip().lower()
    if normalized not in _TEMPLATE_ACTIONS:
        raise DeriskError("template_action must be 'keep', 'strip' or 'replace'.")
    existing_templates = _template_keys(info)
    remove_keys: set[str] = set()
    add_entries: list[tuple[str, str]] = []
    trusted_source = None
    if normalized == "strip":
        remove_keys = set(existing_templates)
        remove_keys.add("tokenizer.chat_templates")
    elif normalized == "replace":
        remove_keys = set(existing_templates)
        remove_keys.add("tokenizer.chat_templates")
        if template_text:
            add_entries = [("tokenizer.chat_template", template_text)]
            trusted_source = "provided template"
        elif official and official.get("templates"):
            add_entries = _template_entries_from_official(official)
            trusted_source = f"official template from {official.get('model_id') or 'base model'}"
        else:
            raise DeriskError(
                "Replacing the template needs a trusted template: provide 'template' or a base model "
                "with an official chat template."
            )
    return (
        remove_keys,
        add_entries,
        {
            "template_action": normalized,
            "removed_template_keys": sorted(remove_keys),
            "added_template_keys": [key for key, _ in add_entries],
            "trusted_template_source": trusted_source,
        },
    )


@dataclass
class CleanCopyDownload:
    filename: str
    size: int
    headers: dict[str, str]
    chunks: Any
    summary: dict[str, Any]


def _clean_filename(original: str) -> str:
    base = original.rsplit("/", 1)[-1]
    stem = base[:-5] if base.lower().endswith(".gguf") else base
    safe = _SAFE_NAME_RE.sub("-", stem).strip("._-") or "model"
    return f"{safe[:110]}-clean.gguf"


async def prepare_local_clean_copy(
    path: str | Path,
    *,
    action: str = "keep",
    template_text: str | None = None,
    base_model: str | None = None,
    token: str | None = None,
) -> CleanCopyDownload:
    raw_path = str(path or "").strip()
    if not raw_path:
        raise DeriskError("Enter a path to a GGUF file.")
    file_path = Path(raw_path).expanduser()
    if not file_path.exists():
        raise FileNotFoundError(f"No file exists at '{raw_path}'.")
    if not file_path.is_file():
        raise DeriskError(f"'{raw_path}' is not a file.")
    try:
        info = gguf.parse_gguf_path(file_path)
    except gguf.GGUFError as exc:
        raise DeriskError(str(exc)) from exc
    official: dict[str, Any] | None = None
    if (action or "keep").lower() == "replace" and not template_text:
        candidates = _base_models_from_gguf(info.metadata)
        official = await resolve_official(
            repository=None,
            base_candidates=candidates,
            override_base=base_model,
            token=token,
        )
    remove_keys, add_entries, option_summary = clean_copy_options(
        info,
        action=action,
        template_text=template_text,
        official=official,
    )
    try:
        plan = gguf.clean_copy_plan(info, remove_keys, add_entries)
    except gguf.GGUFError as exc:
        raise DeriskError(str(exc)) from exc
    summary = {**plan.summary(info), **option_summary, "source": "local"}
    headers = {
        "X-Derisk-Template-Action": option_summary["template_action"],
        "X-Derisk-Output-Size": str(plan.output_size),
        "X-Derisk-Dropped-Trailing-Bytes": str(plan.dropped_trailing_bytes),
    }
    return CleanCopyDownload(
        filename=_clean_filename(file_path.name),
        size=plan.output_size,
        headers=headers,
        chunks=gguf.iter_clean_copy(file_path, info, remove_keys, add_entries),
        summary=summary,
    )


async def prepare_remote_clean_copy(
    model: str,
    file_path: str,
    *,
    action: str = "keep",
    template_text: str | None = None,
    base_model: str | None = None,
    token: str | None = None,
) -> CleanCopyDownload:
    model_id = hf_client.normalize_model_id(model)
    path = (file_path or "").strip().lstrip("/")
    if not path or not path.lower().endswith(".gguf"):
        raise DeriskError("Choose a .gguf file path from the Hugging Face repository.")
    info = await hf_client.fetch_model_info(model_id, token)
    try:
        header_info, prefix, total = await _fetch_remote_header(model_id, path, None, token)
    except gguf.GGUFError as exc:
        raise DeriskError(str(exc)) from exc
    official: dict[str, Any] | None = None
    if (action or "keep").lower() == "replace" and not template_text:
        candidates = _base_models_from_hub_info(info, model_id)
        for candidate in _base_models_from_gguf(header_info.metadata):
            if candidate not in candidates and candidate != model_id:
                candidates.append(candidate)
        official = await resolve_official(
            repository=model_id,
            base_candidates=candidates,
            override_base=base_model,
            token=token,
        )
    remove_keys, add_entries, option_summary = clean_copy_options(
        header_info,
        action=action,
        template_text=template_text,
        official=official,
    )
    try:
        plan = gguf.clean_copy_plan(header_info, remove_keys, add_entries)
    except gguf.GGUFError as exc:
        raise DeriskError(str(exc)) from exc
    if len(prefix) < header_info.data_start and header_info.data_start <= total:
        needed = min(header_info.data_start, REMOTE_HEADER_MAX)
        if needed > len(prefix):
            extra = await hf_client.fetch_range(model_id, path, len(prefix), needed - 1, token)
            if extra is None or len(extra.data) < needed - len(prefix):
                raise DeriskError("The GGUF header padding could not be read for the clean copy.")
            prefix = prefix + extra.data[: needed - len(prefix)]
    if len(prefix) < header_info.data_start:
        raise DeriskError("The GGUF header is too large to rebuild within the remote read limit.")

    def read_at(offset: int, length: int) -> bytes:
        end = offset + length
        if offset < 0 or end > len(prefix):
            raise DeriskError("The GGUF header changed while rebuilding the clean copy.")
        return prefix[offset:end]

    prefix_bytes = gguf.build_clean_copy_prefix(read_at, header_info, plan)
    tensors = sorted(
        (tensor for tensor in header_info.tensors if tensor.byte_size is not None),
        key=lambda tensor: (tensor.rel_offset, tensor.name),
    )

    async def chunks() -> AsyncIterator[bytes]:
        yield prefix_bytes
        cursor = 0
        for tensor in tensors:
            if tensor.rel_offset > cursor:
                yield b"\x00" * (tensor.rel_offset - cursor)
            position = header_info.data_start + tensor.rel_offset
            remaining = tensor.byte_size or 0
            while remaining > 0:
                take = min(remaining, REMOTE_COPY_CHUNK)
                response = await hf_client.fetch_range(model_id, path, position, position + take - 1, token)
                if response is None or len(response.data) != take:
                    raise DeriskError("The tensor data changed while rebuilding the clean copy.")
                yield response.data
                position += take
                remaining -= take
            cursor = tensor.rel_offset + (tensor.byte_size or 0)

    summary = {
        **plan.summary(header_info),
        **option_summary,
        "source": "hf",
        "model_id": model_id,
        "file": path,
    }
    headers = {
        "X-Derisk-Template-Action": option_summary["template_action"],
        "X-Derisk-Output-Size": str(plan.output_size),
        "X-Derisk-Dropped-Trailing-Bytes": str(plan.dropped_trailing_bytes),
    }
    return CleanCopyDownload(
        filename=_clean_filename(path),
        size=plan.output_size,
        headers=headers,
        chunks=chunks(),
        summary=summary,
    )


def diff_two_templates(embedded: str, official: str) -> dict[str, Any]:
    """Small public helper for tests and callers that only need a line diff."""
    return diff_templates(embedded, official)


def compare_embedded_with_official(
    embedded: list[dict[str, Any]], official: dict[str, Any] | None
) -> dict[str, Any]:
    return compare_templates(embedded, official)


__all__ = [
    "CleanCopyDownload",
    "DeriskError",
    "MAX_BATCH_MODELS",
    "analyze_local_layout",
    "analyze_remote_layout",
    "clean_copy_options",
    "compare_embedded_with_official",
    "diff_two_templates",
    "parse_model_list",
    "prepare_local_clean_copy",
    "prepare_remote_clean_copy",
    "resolve_official",
    "safe_preview",
    "scan_huggingface_batch",
    "scan_huggingface_model",
    "scan_local_file",
    "template_comparison",
    "template_sha256",
]
