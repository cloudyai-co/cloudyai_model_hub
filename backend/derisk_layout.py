"""Layout analysis for GGUF files: alignment padding, gaps between tensors and trailing data.

GGUF stores tensor payloads relative to an aligned data start. Any bytes in the alignment
padding, between tensor payloads or after the last tensor are not part of the model weights.
This module inspects those regions (without scanning ordinary weight bytes) and reports
non-zero bytes, digests and a short visible preview so hidden payloads can be identified.

Local scans read the exact padding and trailing regions. Remote scans only use the header
bytes already fetched for metadata plus bounded samples from the end of the file.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .gguf import GGUFInfo, TensorEntry

PREVIEW_BYTES = 96
TAIL_SCAN_BYTES = 64 * 1024
READ_CHUNK = 1024 * 1024
MAX_GAP_ROWS = 64


def safe_preview(data: bytes, limit: int = PREVIEW_BYTES) -> str:
    """A printable, JSON-safe preview of arbitrary bytes (backslash escapes for others)."""
    out: list[str] = []
    for value in data[:limit]:
        if 32 <= value <= 126 and value != 92:
            out.append(chr(value))
        elif value == 92:
            out.append("\\\\")
        elif value == 10:
            out.append("\\n")
        elif value == 13:
            out.append("\\r")
        elif value == 9:
            out.append("\\t")
        else:
            out.append(f"\\x{value:02x}")
    return "".join(out)


def detect_signatures(data: bytes) -> list[str]:
    """Recognise executable, archive and script markers in an untrusted byte sample."""
    if not data:
        return []
    found: list[str] = []

    def add(name: str) -> None:
        if name not in found:
            found.append(name)

    if data.startswith(b"MZ"):
        add("windows_pe")
    if data.startswith(b"\x7fELF"):
        add("elf_binary")
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        add("mach_o_binary")
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        add("zip_archive")
    if data.startswith(b"GGUF"):
        add("nested_gguf")
    if data.startswith((b"#!", b"<?php")):
        add("script_shebang")
    lowered = data[:4096].decode("latin-1", errors="ignore").lower()
    for marker, name in (
        ("powershell", "windows_powershell"),
        ("cmd.exe", "windows_command"),
        ("wscript", "windows_script"),
        ("rundll32", "windows_loader"),
        ("invoke-expression", "powershell_script"),
        ("curl ", "downloader_command"),
        ("wget ", "downloader_command"),
        ("http://", "embedded_url"),
        ("https://", "embedded_url"),
        ("<script", "html_script"),
        ("$(", "shell_substitution"),
    ):
        if marker in lowered:
            add(name)
    return found


def _ordered_tensors(info: GGUFInfo) -> list[TensorEntry]:
    return sorted(
        (tensor for tensor in info.tensors if tensor.byte_size is not None),
        key=lambda tensor: (tensor.rel_offset, tensor.name),
    )


def _gap_ranges(info: GGUFInfo) -> list[dict[str, int]]:
    gaps: list[dict[str, int]] = []
    cursor = 0
    for tensor in _ordered_tensors(info):
        if tensor.rel_offset > cursor:
            gaps.append(
                {
                    "rel_start": cursor,
                    "rel_end": tensor.rel_offset,
                    "length": tensor.rel_offset - cursor,
                }
            )
        cursor = max(cursor, tensor.rel_offset + (tensor.byte_size or 0))
    return gaps


def _scan_region_local(handle: Any, start: int, end: int) -> dict[str, Any]:
    """Hash, count non-zero bytes and preview one byte range of a local file."""
    length = max(0, end - start)
    digest = hashlib.sha256()
    nonzero = 0
    preview = bytearray()
    position = start
    handle.seek(start)
    remaining = length
    while remaining > 0:
        chunk = handle.read(min(remaining, READ_CHUNK))
        if not chunk:
            break
        if len(preview) < PREVIEW_BYTES:
            preview.extend(chunk[: PREVIEW_BYTES - len(preview)])
        nonzero += len(chunk) - chunk.count(0)
        digest.update(chunk)
        remaining -= len(chunk)
        position += len(chunk)
    read_bytes = length - remaining
    return {
        "start": start,
        "end": end,
        "length": length,
        "scanned_bytes": read_bytes,
        "nonzero_bytes": nonzero,
        "sha256": digest.hexdigest(),
        "preview": safe_preview(bytes(preview)),
        "signatures": detect_signatures(bytes(preview)),
    }


def _padding_analysis(data: bytes, start: int) -> dict[str, Any]:
    nonzero = len(data) - data.count(0)
    preview = data[:PREVIEW_BYTES]
    return {
        "start": start,
        "end": start + len(data),
        "length": len(data),
        "scanned_bytes": len(data),
        "nonzero_bytes": nonzero,
        "sha256": hashlib.sha256(data).hexdigest() if data else None,
        "preview": safe_preview(preview),
        "signatures": detect_signatures(preview),
    }


def _layout_issue(
    category: str,
    severity: str,
    description: str,
    snippet: str,
    matched: str = "",
    offset: int | None = None,
) -> dict[str, Any]:
    issue: dict[str, Any] = {
        "category": category,
        "severity": severity,
        "description": description,
        "snippet": snippet,
        "line": 0,
        "node": "GGUF",
        "conditional": False,
        "rule": category,
        "matched": matched,
        "template_key": "gguf:layout",
        "template_name": "layout",
        "source": "layout",
    }
    if offset is not None:
        issue["offset"] = offset
    return issue


def _combine_signatures(*groups: list[str]) -> list[str]:
    combined: list[str] = []
    for group in groups:
        for name in group:
            if name not in combined:
                combined.append(name)
    return combined


def _region_severity(signatures: list[str]) -> str:
    return "high" if signatures else "medium"


def _base_layout(info: GGUFInfo, remote: bool) -> dict[str, Any]:
    return {
        "version": info.version,
        "alignment": info.alignment,
        "header_end": info.header_end,
        "metadata_end": info.metadata_end,
        "tensor_info_end": info.tensor_info_end,
        "data_start": info.data_start,
        "weights_end": info.weights_end,
        "file_size": info.file_size,
        "weight_bytes": max(0, info.weights_end - info.data_start),
        "trailing_bytes": max(0, info.file_size - info.weights_end),
        "remote": remote,
        "remote_weights_scanned": not remote,
    }


def analyze_local_layout(path: str | Path, info: GGUFInfo) -> dict[str, Any]:
    """Inspect alignment padding, inter-tensor gaps and trailing bytes of a local GGUF file."""
    issues: list[dict[str, Any]] = []
    incomplete: list[dict[str, str]] = []
    if info.unknown_quant_types:
        incomplete.append(
            {
                "category": "unknown_quantization",
                "message": "Some tensors use an unknown quantization type; the weight end is uncertain.",
            }
        )
    if info.file_size < info.weights_end:
        incomplete.append(
            {
                "category": "truncated_weights",
                "message": "The file ends before the declared tensor payloads are complete.",
            }
        )

    layout = _base_layout(info, remote=False)
    alignment_padding: dict[str, Any] = {
        "start": info.tensor_info_end,
        "end": info.data_start,
        "length": max(0, info.data_start - info.tensor_info_end),
        "scanned_bytes": 0,
        "nonzero_bytes": 0,
        "sha256": None,
        "preview": "",
        "signatures": [],
    }
    gaps: list[dict[str, Any]] = []
    trailing: dict[str, Any] = {
        "present": info.file_size > info.weights_end,
        "start": info.weights_end,
        "length": max(0, info.file_size - info.weights_end),
        "complete": True,
        "scanned_bytes": 0,
        "nonzero_bytes": None,
        "sha256": None,
        "preview": "",
        "signatures": [],
    }

    if info.unknown_quant_types:
        layout["alignment_padding"] = alignment_padding
        layout["inter_tensor_gaps"] = {
            "count": 0,
            "total_bytes": 0,
            "nonzero_bytes": None,
            "gaps": [],
            "scanned": False,
        }
        layout["trailing_data"] = trailing
        layout["issues"] = issues
        layout["incomplete_reasons"] = incomplete
        return layout

    file_path = Path(path)
    with file_path.open("rb") as handle:
        if info.data_start >= info.tensor_info_end and info.tensor_info_end < info.file_size:
            pad_end = min(info.data_start, info.file_size)
            handle.seek(info.tensor_info_end)
            pad_data = handle.read(pad_end - info.tensor_info_end)
            alignment_padding = _padding_analysis(pad_data, info.tensor_info_end)
            if pad_data and alignment_padding["nonzero_bytes"]:
                signatures = alignment_padding["signatures"]
                severity = _region_severity(signatures)
                issues.append(
                    _layout_issue(
                        "nonzero_alignment_padding",
                        severity,
                        "The alignment padding after the tensor directory contains non-zero bytes.",
                        alignment_padding["preview"],
                        ", ".join(signatures) or f"{alignment_padding['nonzero_bytes']} non-zero bytes",
                        info.tensor_info_end,
                    )
                )

        cursor = 0
        gap_ranges: list[tuple[int, int]] = []
        for tensor in _ordered_tensors(info):
            if tensor.rel_offset % info.alignment != 0:
                issues.append(
                    _layout_issue(
                        "misaligned_tensor",
                        "high",
                        f"Tensor '{tensor.name}' starts at offset {tensor.rel_offset}, which is not "
                        f"aligned to {info.alignment} bytes.",
                        tensor.name,
                        tensor.name,
                        info.data_start + tensor.rel_offset,
                    )
                )
            if tensor.rel_offset < cursor:
                issues.append(
                    _layout_issue(
                        "overlapping_tensors",
                        "high",
                        f"Tensor '{tensor.name}' overlaps the previous tensor payload.",
                        tensor.name,
                        tensor.name,
                        info.data_start + tensor.rel_offset,
                    )
                )
            elif tensor.rel_offset > cursor:
                gap_ranges.append((cursor, tensor.rel_offset))
            cursor = max(cursor, tensor.rel_offset + (tensor.byte_size or 0))
            past_end = tensor.rel_offset + (tensor.byte_size or 0) > max(0, info.file_size - info.data_start)
            if past_end and not any(item["category"] == "truncated_weights" for item in incomplete):
                incomplete.append(
                    {
                        "category": "truncated_weights",
                        "message": f"Tensor '{tensor.name}' extends past the end of the file.",
                    }
                )

        total_gap_bytes = 0
        nonzero_gap_bytes = 0
        all_gap_signatures: list[str] = []
        first_nonzero: dict[str, Any] | None = None
        stored_gaps = 0
        for rel_start, rel_end in gap_ranges:
            start = info.data_start + rel_start
            end = info.data_start + rel_end
            if end > info.file_size:
                end = info.file_size
            region = _scan_region_local(handle, start, end)
            region = {"rel_start": rel_start, "rel_end": rel_end, **region}
            total_gap_bytes += region["length"]
            nonzero_gap_bytes += region["nonzero_bytes"]
            all_gap_signatures = _combine_signatures(all_gap_signatures, region["signatures"])
            if region["nonzero_bytes"] and first_nonzero is None:
                first_nonzero = region
            if stored_gaps < MAX_GAP_ROWS or region["nonzero_bytes"]:
                gaps.append(region)
                stored_gaps += 1
        if len(gap_ranges) > len(gaps):
            layout["inter_tensor_gaps_truncated"] = True
        layout["inter_tensor_gaps"] = {
            "count": len(gap_ranges),
            "total_bytes": total_gap_bytes,
            "nonzero_bytes": nonzero_gap_bytes,
            "signatures": all_gap_signatures,
            "scanned": True,
            "gaps": gaps,
        }
        if nonzero_gap_bytes:
            snippet = first_nonzero["preview"] if first_nonzero else ""
            issues.append(
                _layout_issue(
                    "nonzero_inter_tensor_padding",
                    _region_severity(all_gap_signatures),
                    "Bytes between tensor payloads are not zero; data can be hidden in inter-tensor padding.",
                    snippet,
                    ", ".join(all_gap_signatures) or f"{nonzero_gap_bytes} non-zero bytes",
                    first_nonzero["start"] if first_nonzero else info.data_start,
                )
            )

        if info.file_size > info.weights_end and info.weights_end >= info.data_start:
            region = _scan_region_local(handle, info.weights_end, info.file_size)
            trailing = {
                "present": True,
                "start": info.weights_end,
                "length": region["length"],
                "complete": True,
                "scanned_bytes": region["scanned_bytes"],
                "nonzero_bytes": region["nonzero_bytes"],
                "sha256": region["sha256"],
                "preview": region["preview"],
                "signatures": region["signatures"],
            }
            severity = _region_severity(region["signatures"])
            issues.append(
                _layout_issue(
                    "trailing_data",
                    severity,
                    f"{region['length']:,} bytes are stored after the end of the declared tensor data "
                    f"({region['nonzero_bytes']:,} non-zero).",
                    region["preview"],
                    ", ".join(region["signatures"]) or f"{region['length']} trailing bytes",
                    info.weights_end,
                )
            )

    layout["alignment_padding"] = alignment_padding
    if "inter_tensor_gaps" not in layout:
        layout["inter_tensor_gaps"] = {
            "count": 0,
            "total_bytes": 0,
            "nonzero_bytes": 0,
            "signatures": [],
            "scanned": True,
            "gaps": gaps,
        }
    layout["trailing_data"] = trailing
    layout["issues"] = issues
    layout["incomplete_reasons"] = incomplete
    return layout


def analyze_remote_layout(
    info: GGUFInfo,
    *,
    prefix: bytes = b"",
    tail: bytes = b"",
    trailing_first: bytes = b"",
    tail_start: int | None = None,
    padding_bytes: bytes | None = None,
    prefix_length: int | None = None,
) -> dict[str, Any]:
    """Analyse layout from bounded remote reads.

    ``prefix`` should cover at least bytes ``0..data_start``; ``tail`` holds the last bytes of
    the file starting at ``tail_start``; ``trailing_first`` is a bounded sample starting at
    ``weights_end``. Padding in the header is verified exactly; inter-tensor gaps and long
    trailing regions are reported structurally with sampled previews.
    """
    issues: list[dict[str, Any]] = []
    incomplete: list[dict[str, str]] = []
    if info.unknown_quant_types:
        incomplete.append(
            {
                "category": "unknown_quantization",
                "message": "Some tensors use an unknown quantization type; the weight end is uncertain.",
            }
        )
    if info.file_size < info.weights_end:
        incomplete.append(
            {
                "category": "truncated_weights",
                "message": "The file ends before the declared tensor payloads are complete.",
            }
        )
    incomplete.append(
        {
            "category": "remote_weights_not_scanned",
            "message": "Weights and inter-tensor padding were not downloaded; only the header and bounded "
            "end-of-file samples were inspected.",
        }
    )

    layout = _base_layout(info, remote=True)
    layout["alignment_padding"] = {
        "start": info.tensor_info_end,
        "end": info.data_start,
        "length": max(0, info.data_start - info.tensor_info_end),
        "scanned_bytes": 0,
        "nonzero_bytes": None,
        "sha256": None,
        "preview": "",
        "signatures": [],
        "scanned": False,
    }
    layout["inter_tensor_gaps"] = {
        "count": len(_gap_ranges(info)),
        "total_bytes": sum(gap["length"] for gap in _gap_ranges(info)),
        "nonzero_bytes": None,
        "signatures": [],
        "scanned": False,
        "gaps": [
            {
                "rel_start": gap["rel_start"],
                "rel_end": gap["rel_end"],
                "length": gap["length"],
                "nonzero_bytes": None,
                "preview": "",
                "signatures": [],
                "scanned": False,
            }
            for gap in _gap_ranges(info)[:MAX_GAP_ROWS]
        ],
    }
    trailing: dict[str, Any] = {
        "present": info.file_size > info.weights_end,
        "start": info.weights_end,
        "length": max(0, info.file_size - info.weights_end),
        "complete": False,
        "sampled": True,
        "scanned_bytes": 0,
        "nonzero_bytes": None,
        "sha256": None,
        "sample_sha256": None,
        "preview": "",
        "signatures": [],
    }

    if info.unknown_quant_types:
        layout["trailing_data"] = trailing
        layout["issues"] = issues
        layout["incomplete_reasons"] = incomplete
        return layout

    pad_data = b""
    if padding_bytes is not None:
        pad_data = padding_bytes[: max(0, info.data_start - info.tensor_info_end)]
    elif info.tensor_info_end < info.data_start and info.tensor_info_end < len(prefix):
        end = min(info.data_start, len(prefix))
        pad_data = prefix[info.tensor_info_end : end]
    if pad_data:
        analysis = _padding_analysis(pad_data, info.tensor_info_end)
        analysis["scanned"] = len(pad_data) == max(0, info.data_start - info.tensor_info_end)
        layout["alignment_padding"] = analysis
        if analysis["nonzero_bytes"]:
            signatures = analysis["signatures"]
            issues.append(
                _layout_issue(
                    "nonzero_alignment_padding",
                    _region_severity(signatures),
                    "The alignment padding after the tensor directory contains non-zero bytes.",
                    analysis["preview"],
                    ", ".join(signatures) or f"{analysis['nonzero_bytes']} non-zero bytes",
                    info.tensor_info_end,
                )
            )

    if info.file_size > info.weights_end and info.weights_end >= info.data_start:
        length = info.file_size - info.weights_end
        preview_source = trailing_first
        signatures: list[str] = []
        full_trailing: bytes | None = None
        if tail_start is not None and tail_start <= info.weights_end and tail:
            full_trailing = tail[info.weights_end - tail_start :]
        if full_trailing is not None and len(full_trailing) >= length:
            full_trailing = full_trailing[:length]
            trailing.update(
                {
                    "complete": True,
                    "sampled": False,
                    "scanned_bytes": len(full_trailing),
                    "nonzero_bytes": len(full_trailing) - full_trailing.count(0),
                    "sha256": hashlib.sha256(full_trailing).hexdigest(),
                    "sample_sha256": hashlib.sha256(full_trailing).hexdigest(),
                    "preview": safe_preview(full_trailing[:PREVIEW_BYTES]),
                }
            )
            signatures = detect_signatures(full_trailing[:4096])
        else:
            sample = preview_source[: min(length, PREVIEW_BYTES * 4)]
            tail_sample = tail if tail else b""
            trailing.update(
                {
                    "complete": False,
                    "sampled": True,
                    "scanned_bytes": len(sample) + len(tail_sample),
                    "nonzero_bytes": None,
                    "sha256": None,
                    "sample_sha256": hashlib.sha256(sample + tail_sample).hexdigest(),
                    "preview": safe_preview(sample[:PREVIEW_BYTES]),
                }
            )
            signatures = _combine_signatures(
                detect_signatures(sample[:4096]), detect_signatures(tail_sample[:4096])
            )
        trailing["signatures"] = signatures
        issues.append(
            _layout_issue(
                "trailing_data",
                _region_severity(signatures),
                f"{length:,} bytes are stored after the end of the declared tensor data "
                f"(end-of-file data was sampled).",
                trailing["preview"],
                ", ".join(signatures) or f"{length} trailing bytes",
                info.weights_end,
            )
        )

    layout["trailing_data"] = trailing
    layout["issues"] = issues
    layout["incomplete_reasons"] = incomplete
    return layout
