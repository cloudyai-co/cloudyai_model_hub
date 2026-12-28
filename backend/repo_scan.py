"""Remote repository-level analysis for Hugging Face models.

Extends DE-risk beyond GGUF files to the artifact classes documented in JFrog's December 2026
Hugging Face campaign report: SafeTensors parser edge cases, malicious pickles disguised as tensor
files, PyTorch ZIP archives, model-card/metadata injection and SSRF probes, commit-history TOCTOU
file swaps, and browser reconnaissance scripts in linked Spaces.
"""

from __future__ import annotations

import asyncio
import json
import re
import struct
from typing import Any

from . import hf_client
from .supply_chain import (
    classify_artifact,
    scan_artifact_bytes,
    scan_metadata_object,
    scan_model_card,
)
from .template_scan import analyze_template, risk_from_findings

MAX_TEXT_FILES = 24
MAX_TEXT_FILE_BYTES = 512 * 1024
MAX_README_BYTES = 512 * 1024
MAX_BINARY_FILES = 16
MAX_BINARY_PREFIX = 4 * 1024 * 1024
MAX_SAFETENSORS_HEADER_FETCH = 4 * 1024 * 1024
MAX_COMMITS = 12
MAX_COMMIT_FILE_CHECKS = 10
MAX_SPACE_FILES = 8
MAX_SPACE_IDS = 2

_TEXT_EXTENSIONS = (
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".html",
    ".htm",
    ".sh",
    ".ps1",
    ".bat",
    ".cfg",
    ".ini",
    ".toml",
)
_BINARY_EXTENSIONS = (
    ".safetensors",
    ".bin",
    ".pt",
    ".pth",
    ".ckpt",
    ".pkl",
    ".pickle",
    ".joblib",
)
_SUSPICIOUS_NAME_RE = re.compile(
    r"(?i)(probe|ssrf|inject|pkl|pickle|toctou|malicious|evil|payload|exploit|swap|sqli|crlf|"
    r"yaml|torchzip|backdoor|rat|trojan|payload|exec|system)"
)
_CONFIG_NAMES = (
    "config.json",
    "adapter_config.json",
    "model_index.json",
    "tokenizer_config.json",
    "chat_template.json",
    "chat_template.jinja",
    "special_tokens_map.json",
    "generation_config.json",
)
_SUSPICIOUS_COMMIT_RE = re.compile(
    r"(?i)\b(?:swap[-_ ]?pkl|pre[-_ ]?valid|toctou|malicious[-_ ]?pickle|pkl[-_ ]?swap|"
    r"swap[-_ ]?payload|inject[-_ ]?payload|pkl_exec|pkl_ossystem|torchzip)\b"
)
_SWAP_CLASSES = {"pickle", "zip"}
_VALID_CLASSES = {"safetensors", "data", "lfs_pointer"}
_LABELS = {
    "format": "Format",
    "protocol": "Protocol",
    "opcodes": "Opcodes",
    "globals": "Globals",
    "dangerous_globals": "Dangerous globals",
    "environment_keys": "Environment keys",
    "urls": "Collector URLs",
    "strings_count": "Strings",
    "complete": "Complete",
    "header_length": "Header length",
    "tensor_count": "Tensors",
    "metadata_keys": "Metadata keys",
    "dtypes": "Dtypes",
    "valid": "Header valid",
    "truncated": "Truncated",
    "members": "Archive members",
    "pkl_members": "Pickle members",
    "char_count": "Characters",
    "lines": "Lines",
    "magic": "Magic bytes",
    "commits_analyzed": "Commits analyzed",
    "commits_available": "Commits available",
    "files_checked": "Revision files checked",
    "transitions": "File transitions",
    "suspicious_commits": "Suspicious commit messages",
    "readme_chars": "Model card chars",
    "tensor_templates": "Tokenizer templates",
}


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(
        findings,
        key=lambda f: (
            order.get(str(f.get("severity", "info")), 5),
            str(f.get("category", "")),
            str(f.get("matched", ""))[:80],
        ),
    )


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    unique: list[dict[str, Any]] = []
    for finding in _sort_findings(findings):
        identity = (
            finding.get("file"),
            finding.get("source"),
            finding.get("category"),
            str(finding.get("matched", "")).lower()[:120],
            str(finding.get("snippet", ""))[:80],
        )
        if identity in seen:
            continue
        seen.add(identity)
        unique.append(finding)
    return unique


def _dedupe_iocs(iocs: list[dict[str, str]]) -> list[dict[str, str]]:
    found: dict[tuple[str, str], dict[str, str]] = {}
    for item in iocs:
        key = (str(item.get("type", "")), str(item.get("value", "")).lower())
        if not key[1] or key in found:
            continue
        found[key] = item
    return sorted(found.values(), key=lambda item: (item.get("type", ""), item.get("value", "").lower()))


def _details_list(details: dict[str, Any]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for key, value in details.items():
        if value is None or value == "" or value == []:
            continue
        if isinstance(value, bool):
            rendered = "yes" if value else "no"
        elif isinstance(value, (list, tuple, set)):
            items = [str(item) for item in value]
            rendered = ", ".join(items[:8]) + (f" (+{len(items) - 8})" if len(items) > 8 else "")
        else:
            rendered = str(value)
        if len(rendered) > 300:
            rendered = rendered[:297] + "..."
        output.append(
            {
                "label": _LABELS.get(key, key.replace("_", " ").title()),
                "value": rendered,
                "mono": key in {"globals", "dangerous_globals", "members", "pkl_members", "urls", "magic"},
            }
        )
    return output


def _enrich_findings(findings: list[dict[str, Any]], path: str, name: str) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        item.setdefault("source", "repository")
        item["file"] = path
        if not item.get("template_key"):
            item["template_key"] = path
        if not item.get("template_name"):
            item["template_name"] = name
        enriched.append(item)
    return enriched


def _file_result(
    *,
    path: str,
    name: str,
    format_name: str,
    size: int,
    sha256: str | None,
    findings: list[dict[str, Any]],
    iocs: list[dict[str, str]] | None = None,
    details: dict[str, Any] | None = None,
    notes: list[str] | None = None,
    incomplete_reasons: list[dict[str, str]] | None = None,
    error: str | None = None,
    remote: bool = True,
) -> dict[str, Any]:
    enriched = _dedupe_findings(_enrich_findings(findings, path, name))
    reasons = list(incomplete_reasons or [])
    if error:
        verdict = "ERROR"
    elif any(finding.get("severity") == "critical" for finding in enriched):
        verdict = "MALICIOUS"
    elif any(finding.get("severity") in {"high", "medium"} for finding in enriched):
        verdict = "SUSPICIOUS"
    elif reasons or any(finding.get("severity") == "low" for finding in enriched):
        verdict = "INCOMPLETE" if reasons else "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    result = {
        "path": path,
        "name": name,
        "format": format_name,
        "size": size,
        "sha256": sha256,
        "remote": remote,
        "verdict": verdict,
        "risk_score": risk_from_findings(enriched) if enriched else 0,
        "finding_count": len(enriched),
        "findings": enriched,
        "templates": [],
        "comparison": None,
        "layout": None,
        "gguf": None,
        "details": _details_list(details or {}),
        "incomplete_reasons": reasons,
        "notes": list(notes or []),
        "error": error,
        "iocs": _dedupe_iocs(iocs or []),
    }
    return result


def _entry_size(entry: dict[str, Any]) -> int | None:
    lfs = entry.get("lfs")
    for value in (entry.get("size"), lfs.get("size") if isinstance(lfs, dict) else None):
        if isinstance(value, int) and value >= 0:
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def _entry_sha(entry: dict[str, Any]) -> str | None:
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


def _path_priority(path: str, *, binary: bool) -> tuple[int, int, str]:
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if _SUSPICIOUS_NAME_RE.search(path):
        priority = 0
    elif name in _CONFIG_NAMES or name.startswith("chat_template"):
        priority = 1
    elif lower.endswith((".py", ".js", ".mjs", ".html", ".htm", ".sh")):
        priority = 2
    else:
        priority = 3
    if not binary and lower.endswith((".safetensors", ".bin", ".pt", ".pkl")):
        priority += 1
    return priority, 0 if binary else 0, lower


def _select_entries(
    tree_entries: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any] | None]:
    text_entries: list[dict[str, Any]] = []
    binary_entries: list[dict[str, Any]] = []
    readme_entry: dict[str, Any] | None = None
    for entry in tree_entries:
        if entry.get("type", "file") != "file":
            continue
        path = str(entry.get("path") or "")
        if not path:
            continue
        lower = path.lower()
        name = lower.rsplit("/", 1)[-1]
        if lower.endswith(".gguf"):
            continue
        if name == "readme.md" and readme_entry is None:
            readme_entry = entry
            continue
        if lower.endswith(_BINARY_EXTENSIONS):
            binary_entries.append(entry)
        elif lower.endswith(_TEXT_EXTENSIONS) or name in _CONFIG_NAMES or name.startswith("chat_template"):
            if name in {".gitattributes", ".gitignore", "license", "notice"}:
                continue
            text_entries.append(entry)
    text_entries.sort(key=lambda e: (_path_priority(str(e.get("path")), binary=False), _entry_size(e) or 0))
    binary_entries.sort(key=lambda e: (_path_priority(str(e.get("path")), binary=True), _entry_size(e) or 0))
    return text_entries[:MAX_TEXT_FILES], binary_entries[:MAX_BINARY_FILES], readme_entry


async def _fetch_bytes(
    model_id: str,
    path: str,
    start: int,
    end: int,
    token: str | None,
    *,
    revision: str = "main",
    repo_type: str = "models",
) -> bytes | None:
    if end < start:
        return b""
    response = await hf_client.fetch_range(
        model_id,
        path,
        start,
        end,
        token,
        revision=revision,
        repo_type=repo_type,
    )
    if response is None or response.status == 416:
        return None
    return response.data


async def _scan_metadata(
    model_id: str, info: dict[str, Any], readme_entry: dict[str, Any] | None, token: str | None
) -> tuple[dict[str, Any], list[str]]:
    findings: list[dict[str, Any]] = []
    iocs: list[dict[str, str]] = []
    notes: list[str] = []
    metadata_view = {key: value for key, value in info.items() if key not in {"siblings", "spaces"}}
    meta_findings, meta_iocs = scan_metadata_object(
        metadata_view, source="metadata", path=f"huggingface.co/{model_id}"
    )
    findings.extend(meta_findings)
    iocs.extend(meta_iocs)
    readme_text = ""
    if readme_entry is not None:
        size = _entry_size(readme_entry) or MAX_README_BYTES
        try:
            data = await _fetch_bytes(model_id, "README.md", 0, min(size, MAX_README_BYTES) - 1, token)
        except hf_client.HubError as exc:
            data = None
            notes.append(f"README.md could not be read ({exc.__class__.__name__}).")
        if data is not None:
            readme_text = data.decode("utf-8", errors="replace")
            card_findings, card_iocs = scan_model_card(readme_text, source="README.md")
            findings.extend(card_findings)
            iocs.extend(card_iocs)
            if size > len(data):
                notes.append("README.md was scanned up to 512 KiB.")
        elif not notes:
            notes.append("README.md could not be read from the Hub.")
    details = {
        "readme_chars": len(readme_text),
        "author": info.get("author"),
        "created_at": info.get("createdAt"),
        "downloads": info.get("downloads"),
        "tags": len(info.get("tags") or []),
    }
    result = _file_result(
        path=f"huggingface.co/{model_id}",
        name="Model metadata & card",
        format_name="metadata",
        size=len(readme_text.encode("utf-8")),
        sha256=None,
        findings=findings,
        iocs=iocs,
        details=details,
        notes=notes,
    )
    return result, notes


def _iter_chat_templates(value: Any) -> list[tuple[str, str]]:
    templates: list[tuple[str, str]] = []

    def add(name: str, text: Any) -> None:
        if isinstance(text, str) and text.strip() and all(name != existing[0] for existing in templates):
            templates.append((name, text))

    if isinstance(value, str):
        add("default", value)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                add("default" if index == 0 else f"template_{index + 1}", item)
            elif isinstance(item, dict):
                add(
                    str(item.get("name") or ("default" if index == 0 else f"template_{index + 1}")),
                    item.get("template", item.get("chat_template")),
                )
    elif isinstance(value, dict):
        if isinstance(value.get("template"), str):
            add(str(value.get("name") or "default"), value.get("template"))
        else:
            for name, item in value.items():
                add(str(name), item)
    return templates


def _tokenizer_template_findings(data: bytes, path: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        return [], {}
    if not isinstance(parsed, dict):
        return [], {}
    value = parsed.get("chat_template")
    templates = _iter_chat_templates(value)
    findings: list[dict[str, Any]] = []
    for name, text in templates:
        analysis = analyze_template(
            text,
            key="tokenizer.chat_template" if name == "default" else f"tokenizer.chat_template.{name}",
            name=name,
        )
        for finding in analysis["findings"]:
            enriched = dict(finding)
            enriched["source"] = "template"
            enriched["template_key"] = analysis["template_key"]
            enriched["template_name"] = name
            findings.append(enriched)
    return findings, {"tensor_templates": len(templates)}


async def _scan_text_entry(
    model_id: str, entry: dict[str, Any], token: str | None
) -> tuple[dict[str, Any] | None, str | None]:
    path = str(entry.get("path") or "")
    name = path.rsplit("/", 1)[-1]
    size = _entry_size(entry)
    limit = min(size or MAX_TEXT_FILE_BYTES, MAX_TEXT_FILE_BYTES)
    if limit <= 0:
        return None, f"{path} is empty"
    data = await _fetch_bytes(model_id, path, 0, limit - 1, token)
    if data is None:
        return None, f"{path} could not be read from the Hub."
    text = data.decode("utf-8", errors="replace")
    artifact = scan_artifact_bytes(data, size if size is not None else len(data), path, name=name)
    findings = list(artifact["findings"])
    iocs = list(artifact["iocs"])
    details = dict(artifact["details"])
    if name.lower() == "tokenizer_config.json":
        template_findings, template_details = _tokenizer_template_findings(data, path)
        findings.extend(template_findings)
        details.update(template_details)
    if name.lower().endswith(".json"):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            json_findings, json_iocs = scan_metadata_object(parsed, source=path)
            findings.extend(json_findings)
            iocs.extend(json_iocs)
    notes: list[str] = []
    reasons: list[dict[str, str]] = []
    if size is not None and len(data) < size:
        notes.append(f"{path} was scanned up to 512 KiB.")
        reasons.append(
            {
                "category": "text_scan_limited",
                "message": f"{path} is {size:,} bytes; only the first {len(data):,} bytes were scanned.",
            }
        )
    details["format"] = "text"
    result = _file_result(
        path=path,
        name=name,
        format_name="config" if name.lower().endswith((".json", ".yaml", ".yml", ".toml")) else "text",
        size=size if size is not None else len(data),
        sha256=_entry_sha(entry),
        findings=findings,
        iocs=iocs,
        details=details,
        notes=notes,
        incomplete_reasons=reasons,
    )
    return result, None


async def _scan_binary_entry(
    model_id: str, entry: dict[str, Any], token: str | None
) -> tuple[dict[str, Any] | None, str | None]:
    path = str(entry.get("path") or "")
    name = path.rsplit("/", 1)[-1]
    size = _entry_size(entry) or 0
    if size <= 0:
        return None, f"{path} is empty"
    lower = path.lower()
    first_end = min(size, 64 * 1024) - 1
    prefix = await _fetch_bytes(model_id, path, 0, first_end, token)
    if prefix is None:
        return None, f"{path} could not be read from the Hub."
    data = bytes(prefix)
    reason_messages: list[str] = []
    notes: list[str] = []
    artifact_class = classify_artifact(data, size)
    if lower.endswith(".safetensors") and len(data) >= 8 and artifact_class not in {"pickle", "zip"}:
        header_len = struct.unpack_from("<Q", data[:8])[0]
        header_end = 8 + header_len
        if header_end > len(data) and header_end <= size and header_len <= MAX_SAFETENSORS_HEADER_FETCH:
            more = await _fetch_bytes(model_id, path, len(data), header_end - 1, token)
            if more:
                data += more
            else:
                notes.append(f"{path}: SafeTensors header bytes could not be fully read.")
    elif lower.endswith(".safetensors") and artifact_class in {"pickle", "zip"}:
        target = min(size, MAX_BINARY_PREFIX)
        if target > len(data):
            more = await _fetch_bytes(model_id, path, len(data), target - 1, token)
            if more:
                data += more
    elif lower.endswith((".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib")):
        target = min(size, MAX_BINARY_PREFIX)
        if target > len(data):
            more = await _fetch_bytes(model_id, path, len(data), target - 1, token)
            if more:
                data += more
        if size > len(data):
            reason_messages.append(f"Only the first {len(data):,} of {size:,} bytes were scanned.")
    result = scan_artifact_bytes(data, size, path, name=name)
    findings = result["findings"]
    iocs = result["iocs"]
    details = dict(result["details"])
    reasons: list[dict[str, str]] = []
    if reason_messages:
        reasons.append({"category": "artifact_scan_limited", "message": " ".join(reason_messages)})
    if not result.get("details", {}).get("complete", True) and lower.endswith(".safetensors"):
        notes.append(f"{path}: SafeTensors header could not be completely read within the scan limit.")
    format_name = "safetensors" if lower.endswith(".safetensors") else "pickle"
    if artifact_class == "zip":
        format_name = "torch_zip"
    elif artifact_class == "pickle":
        format_name = "pickle"
    if lower.endswith(".safetensors") and artifact_class == "pickle":
        format_name = "pickle_disguised"
    file_result = _file_result(
        path=path,
        name=name,
        format_name=format_name,
        size=size,
        sha256=_entry_sha(entry),
        findings=findings,
        iocs=iocs,
        details=details,
        notes=notes,
        incomplete_reasons=reasons,
    )
    return file_result, None


async def _classify_revision_file(
    model_id: str,
    path: str,
    revision: str,
    size: int | None,
    token: str | None,
) -> str | None:
    data = await _fetch_bytes(model_id, path, 0, 63, token, revision=revision)
    if data is None:
        return None
    return classify_artifact(data, size or len(data))


async def _scan_commit_history(model_id: str, token: str | None) -> tuple[dict[str, Any] | None, str | None]:
    try:
        commits = await hf_client.fetch_commits(model_id, token, limit=MAX_COMMITS)
    except hf_client.HubError as exc:
        return None, f"Commit history could not be read ({exc.__class__.__name__})."
    if not commits:
        return None, None
    commits = commits[:MAX_COMMITS]
    semaphore = asyncio.Semaphore(4)

    async def tree_for(commit: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
        sha = str(commit.get("id") or "")
        if not sha:
            return commit, None
        async with semaphore:
            try:
                tree = await hf_client.fetch_file_tree(model_id, token, revision=sha)
            except hf_client.HubError:
                tree = None
        return commit, tree

    pairs = await asyncio.gather(*(tree_for(commit) for commit in commits))
    revisions = [(commit, tree) for commit, tree in pairs if tree]
    findings: list[dict[str, Any]] = []
    details: dict[str, Any] = {
        "commits_available": len(commits),
        "commits_analyzed": len(revisions),
        "files_checked": 0,
        "transitions": [],
        "suspicious_commits": [],
    }
    suspicious_messages: list[str] = []
    for commit in commits:
        text = f"{commit.get('title') or ''} {commit.get('message') or ''}".strip()
        if _SUSPICIOUS_COMMIT_RE.search(text):
            suspicious_messages.append(f"{str(commit.get('id') or '')[:8]}: {text[:120]}")
            findings.append(
                {
                    "category": "suspicious_commit_message",
                    "severity": "high",
                    "description": "Commit message uses wording associated with validation/swap test commits "
                    f"('{text[:120]}').",
                    "snippet": text[:200],
                    "line": 0,
                    "node": "GitHistory",
                    "conditional": False,
                    "rule": "suspicious_commit_message",
                    "matched": text[:120],
                    "template_key": "git-history",
                    "template_name": "commit history",
                    "source": "history",
                }
            )
    details["suspicious_commits"] = suspicious_messages[:10]
    checked = 0
    transitions: list[str] = []
    truncated_changes = False
    for index in range(len(revisions) - 1):
        newer, newer_tree = revisions[index]
        older, older_tree = revisions[index + 1]
        newer_sha = str(newer.get("id") or "")
        older_sha = str(older.get("id") or "")
        newer_map = {
            str(entry.get("path") or ""): entry
            for entry in newer_tree or []
            if entry.get("type", "file") == "file"
        }
        older_map = {
            str(entry.get("path") or ""): entry
            for entry in older_tree or []
            if entry.get("type", "file") == "file"
        }
        for path in sorted(set(newer_map) & set(older_map)):
            lower = path.lower()
            if not lower.endswith(_BINARY_EXTENSIONS):
                continue
            new_entry = newer_map[path]
            old_entry = older_map[path]
            new_identity = (new_entry.get("oid"), _entry_sha(new_entry), _entry_size(new_entry))
            old_identity = (old_entry.get("oid"), _entry_sha(old_entry), _entry_size(old_entry))
            if new_identity == old_identity:
                continue
            if checked >= MAX_COMMIT_FILE_CHECKS:
                truncated_changes = True
                break
            checked += 1
            new_class, old_class = await asyncio.gather(
                _classify_revision_file(model_id, path, newer_sha, _entry_size(new_entry), token),
                _classify_revision_file(model_id, path, older_sha, _entry_size(old_entry), token),
            )
            if new_class is None or old_class is None or new_class == old_class:
                continue
            if (new_class in _SWAP_CLASSES and old_class in _VALID_CLASSES) or (
                old_class in _SWAP_CLASSES and new_class in _VALID_CLASSES
            ):
                commit_text = f"{(newer.get('title') or '')} / {(newer.get('message') or '')}".strip()
                description = (
                    f"File '{path}' changed from {old_class} to {new_class} between commits "
                    f"{older_sha[:8]} and {newer_sha[:8]}"
                    + (f" ('{commit_text[:80]}')" if commit_text else "")
                    + ": a tensor/SafeTensors file replaced by executable pickle/ZIP content "
                    "(TOCTOU test pattern)."
                )
                transitions.append(f"{path}: {old_class} → {new_class} ({older_sha[:8]} → {newer_sha[:8]})")
                findings.append(
                    {
                        "category": "commit_history_file_swap",
                        "severity": "critical",
                        "description": description,
                        "snippet": f"{path}: {old_class} -> {new_class}",
                        "line": 0,
                        "node": "GitHistory",
                        "conditional": False,
                        "rule": "toctou_file_swap",
                        "matched": path,
                        "template_key": "git-history",
                        "template_name": "commit history",
                        "source": "history",
                    }
                )
        if truncated_changes:
            break
    details["files_checked"] = checked
    details["transitions"] = transitions[:20]
    if truncated_changes:
        findings.append(
            {
                "category": "history_analysis_limited",
                "severity": "info",
                "description": "Commit-history analysis reached its file-change limit; older changes "
                "were not checked.",
                "snippet": f"{checked} changed binary files checked",
                "line": 0,
                "node": "GitHistory",
                "conditional": False,
                "rule": "history_limit",
                "matched": str(checked),
                "template_key": "git-history",
                "template_name": "commit history",
                "source": "history",
            }
        )
    reasons: list[dict[str, str]] = []
    notes: list[str] = []
    if len(revisions) < len(commits):
        notes.append("Some commit trees could not be read; history analysis is partial.")
        reasons.append(
            {
                "category": "history_partial",
                "message": "Some commit trees could not be read; revisitation analysis is partial.",
            }
        )
    result = _file_result(
        path="git-history",
        name="Commit history",
        format_name="history",
        size=0,
        sha256=None,
        findings=findings,
        details=details,
        notes=notes,
        incomplete_reasons=reasons,
    )
    result["templates"] = []
    return result, None


def _space_ids(info: dict[str, Any]) -> list[str]:
    raw = info.get("spaces")
    ids: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and "/" in item:
                space_id = item
            elif isinstance(item, dict):
                space_id = str(item.get("id") or item.get("name") or "")
            else:
                continue
            if space_id and space_id not in ids:
                ids.append(space_id)
    return ids[:MAX_SPACE_IDS]


async def _scan_spaces(
    model_id: str, info: dict[str, Any], token: str | None
) -> tuple[list[dict[str, Any]], list[str]]:
    files: list[dict[str, Any]] = []
    notes: list[str] = []
    for space_id in _space_ids(info):
        try:
            tree = await hf_client.fetch_space_tree(space_id, token)
        except hf_client.HubError:
            tree = None
        if not tree:
            notes.append(f"Linked Space {space_id} could not be read.")
            continue
        scripts = [
            entry
            for entry in tree
            if entry.get("type", "file") == "file"
            and str(entry.get("path") or "").lower().endswith((".js", ".mjs", ".html", ".htm"))
        ]
        scripts.sort(key=lambda e: (_path_priority(str(e.get("path")), binary=False), _entry_size(e) or 0))
        for entry in scripts[:MAX_SPACE_FILES]:
            path = str(entry.get("path") or "")
            name = path.rsplit("/", 1)[-1]
            size = _entry_size(entry) or 0
            limit = min(size or 256 * 1024, 256 * 1024)
            if limit <= 0:
                continue
            data = await _fetch_bytes(space_id, path, 0, limit - 1, token, repo_type="spaces")
            if data is None:
                notes.append(f"Space file {space_id}/{path} could not be read.")
                continue
            artifact = scan_artifact_bytes(data, size or len(data), path, name=name)
            result = _file_result(
                path=f"spaces/{space_id}/{path}",
                name=name,
                format_name="space_script",
                size=size or len(data),
                sha256=_entry_sha(entry),
                findings=artifact["findings"],
                iocs=artifact["iocs"],
                details=artifact["details"],
            )
            files.append(result)
    return files, notes


async def analyze_repository(
    model_id: str,
    info: dict[str, Any],
    tree: list[dict[str, Any]] | None,
    token: str | None = None,
) -> dict[str, Any]:
    entries = [item for item in (tree or []) if isinstance(item, dict)]
    text_entries, binary_entries, readme_entry = _select_entries(entries)
    notes: list[str] = []
    files: list[dict[str, Any]] = []
    indicators: list[dict[str, str]] = []

    total_text = sum(1 for e in entries if str(e.get("path") or "").lower().endswith(_TEXT_EXTENSIONS))
    total_binary = sum(1 for e in entries if str(e.get("path") or "").lower().endswith(_BINARY_EXTENSIONS))
    if total_text > MAX_TEXT_FILES:
        notes.append(
            f"{total_text - MAX_TEXT_FILES} text/config file(s) were not scanned (limit {MAX_TEXT_FILES})."
        )
    if total_binary > MAX_BINARY_FILES:
        notes.append(
            f"{total_binary - MAX_BINARY_FILES} binary model file(s) were not scanned "
            f"(limit {MAX_BINARY_FILES})."
        )

    async def guarded_text(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        try:
            return await _scan_text_entry(model_id, entry, token)
        except hf_client.HubError as exc:
            return None, f"{entry.get('path')} could not be read ({exc.__class__.__name__})."

    async def guarded_binary(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        try:
            return await _scan_binary_entry(model_id, entry, token)
        except hf_client.HubError as exc:
            return None, f"{entry.get('path')} could not be read ({exc.__class__.__name__})."

    sem_text = asyncio.Semaphore(6)
    sem_binary = asyncio.Semaphore(4)

    async def run_text(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        async with sem_text:
            return await guarded_text(entry)

    async def run_binary(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        async with sem_binary:
            return await guarded_binary(entry)

    tasks = [
        _scan_metadata(model_id, info, readme_entry, token),
        _scan_commit_history(model_id, token),
        _scan_spaces(model_id, info, token),
        *(run_text(entry) for entry in text_entries),
        *(run_binary(entry) for entry in binary_entries),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for index, result in enumerate(results):
        if isinstance(result, BaseException):
            notes.append(f"Repository analysis task failed ({result.__class__.__name__}).")
            continue
        if index == 0:
            metadata_result, metadata_notes = result  # type: ignore[misc]
            files.append(metadata_result)
            indicators.extend(metadata_result.get("iocs", []))
            notes.extend(metadata_notes)
            continue
        if index == 1:
            history_result, history_note = result  # type: ignore[misc]
            if history_result is not None:
                files.append(history_result)
                indicators.extend(history_result.get("iocs", []))
                notes.extend(history_result.get("notes", []))
            elif history_note:
                notes.append(history_note)
            continue
        if index == 2:
            space_files, space_notes = result  # type: ignore[misc]
            files.extend(space_files)
            notes.extend(space_notes)
            for space_file in space_files:
                indicators.extend(space_file.get("iocs", []))
            continue
        entry_result, note = result  # type: ignore[misc]
        if entry_result is not None:
            files.append(entry_result)
            indicators.extend(entry_result.get("iocs", []))
        if note:
            notes.append(note)
    seen_notes: list[str] = []
    for note in notes:
        if note not in seen_notes and len(seen_notes) < 30:
            seen_notes.append(note)
    return {
        "files": files,
        "indicators": _dedupe_iocs(indicators),
        "notes": seen_notes,
    }
