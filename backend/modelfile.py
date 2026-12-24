"""Ollama Modelfile parser and risk scanner.

A Modelfile is a short instruction list (``FROM``, ``PARAMETER``, ``TEMPLATE``, ``SYSTEM``,
``MESSAGE``, ``ADAPTER``, ``LICENSE``). Templates use Go template syntax rather than Jinja, so
they are scanned as text with the same command, executable, downloader and hidden-text rules used
for GGUF chat templates.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from .template_scan import scan_plain_text

MAX_MODELFILE_BYTES = 2 * 1024 * 1024
MAX_MODELFILE_PREVIEW = 4000

_INSTRUCTION_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*)\b\s*(.*)$")
_KNOWN = {"from", "parameter", "template", "system", "message", "license", "adapter"}


@dataclass
class ModelfileInstruction:
    kind: str
    value: str
    line: int
    name: str | None = None


@dataclass
class Modelfile:
    instructions: list[ModelfileInstruction] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    source: str = ""


def _read_value(source: str, start: int, line: int) -> tuple[str, int, list[str]]:
    """Read a Modelfile value at ``start``; supports triple-quoted multiline strings."""
    errors: list[str] = []
    length = len(source)
    while start < length and source[start] in " \t":
        start += 1
    if start >= length or source[start] in "\r\n":
        return "", start, errors
    for quote in ('"""', "'''"):
        if source.startswith(quote, start):
            end = source.find(quote, start + 3)
            if end < 0:
                errors.append(f"Unclosed {quote} string on line {line}")
                return source[start + 3 :], length, errors
            value = source[start + 3 : end]
            return value, end + 3, errors
    if source[start] in {'"', "'"}:
        quote_char = source[start]
        index = start + 1
        out: list[str] = []
        escaped = False
        while index < length and source[index] not in "\r\n":
            char = source[index]
            if escaped:
                out.append({"n": "\n", "t": "\t", "r": "\r"}.get(char, char))
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote_char:
                return "".join(out), index + 1, errors
            else:
                out.append(char)
            index += 1
        errors.append(f"Unclosed {quote_char} string on line {line}")
        return "".join(out), index, errors
    end = source.find("\n", start)
    if end < 0:
        end = length
    return source[start:end].strip(), end, errors


def _skip_line(source: str, index: int) -> int:
    newline = source.find("\n", index)
    return len(source) if newline < 0 else newline + 1


def parse_modelfile(source: str) -> Modelfile:
    """Parse an Ollama Modelfile leniently into instructions, keeping line numbers."""
    text = source if isinstance(source, str) else str(source or "")
    parsed = Modelfile(source=text)
    length = len(text)
    index = 0
    line = 1
    while index < length:
        line_start = index
        while index < length and text[index] in " \t":
            index += 1
        if index >= length:
            break
        char = text[index]
        if char in "\r\n":
            index = _skip_line(text, index)
            line += 1
            continue
        if char == "#":
            index = _skip_line(text, index)
            line += 1
            continue
        line_end = text.find("\n", index)
        if line_end < 0:
            line_end = length
        raw_line = text[index:line_end].rstrip("\r")
        match = _INSTRUCTION_RE.match(raw_line)
        if match is None:
            parsed.errors.append({"line": line, "message": "Unrecognised Modelfile line"})
            index = _skip_line(text, index)
            line += 1
            continue
        kind = match.group(1).upper()
        remainder = match.group(2)
        value_start = index + match.start(2)
        if kind.lower() not in _KNOWN:
            parsed.errors.append({"line": line, "message": f"Unknown instruction {kind}"})
            index = _skip_line(text, index)
            line += 1
            continue
        if kind == "PARAMETER":
            name_match = re.match(r"([A-Za-z0-9_.-]+)\s*(.*)", remainder)
            if name_match is None or not name_match.group(2):
                parsed.errors.append({"line": line, "message": "PARAMETER needs a name and value"})
                new_index = _skip_line(text, index)
                line += text.count("\n", line_start, new_index)
                index = new_index
                continue
            param_name = name_match.group(1)
            rest_start = value_start + name_match.start(2)
            value, next_index, errors = _read_value(text, rest_start, line)
            parsed.instructions.append(ModelfileInstruction("PARAMETER", value, line, name=param_name))
            for message in errors:
                parsed.errors.append({"line": line, "message": message})
            new_index = _skip_line(text, next_index) if next_index < length else length
            line += text.count("\n", line_start, new_index)
            index = new_index
            continue
        if kind == "MESSAGE":
            role_match = re.match(r"([A-Za-z]+)\s+(.*)", remainder, re.DOTALL)
            if role_match is None:
                parsed.errors.append({"line": line, "message": "MESSAGE needs a role and text"})
                new_index = _skip_line(text, index)
                line += text.count("\n", line_start, new_index)
                index = new_index
                continue
            role = role_match.group(1).lower()
            rest_start = value_start + role_match.start(2)
            value, next_index, errors = _read_value(text, rest_start, line)
            parsed.instructions.append(ModelfileInstruction("MESSAGE", value, line, name=role))
            for message in errors:
                parsed.errors.append({"line": line, "message": message})
            new_index = _skip_line(text, next_index) if next_index < length else length
            line += text.count("\n", line_start, new_index)
            index = new_index
            continue
        value, next_index, errors = _read_value(text, value_start, line)
        parsed.instructions.append(ModelfileInstruction(kind, value, line))
        for message in errors:
            parsed.errors.append({"line": line, "message": message})
        new_index = _skip_line(text, next_index) if next_index < length else length
        line += text.count("\n", line_start, new_index)
        index = new_index
    return parsed


def _preview(text: str) -> str:
    if len(text) <= MAX_MODELFILE_PREVIEW:
        return text
    return text[:MAX_MODELFILE_PREVIEW] + "\n\u2026 (truncated)"


def scan_modelfile(source: str) -> dict[str, Any]:
    """Parse and scan an Ollama Modelfile. Returns a JSON-serialisable result."""
    text = source if isinstance(source, str) else str(source or "")
    parsed = parse_modelfile(text)
    templates: list[dict[str, Any]] = []
    system_parts: list[dict[str, Any]] = []
    other_blocks: list[dict[str, Any]] = []
    from_value: str | None = None
    parameters: dict[str, str] = {}
    messages: list[dict[str, Any]] = []
    adapter: str | None = None
    template_index = 0

    for instruction in parsed.instructions:
        kind = instruction.kind
        if kind == "FROM":
            from_value = instruction.value
        elif kind == "PARAMETER" and instruction.name:
            parameters[instruction.name] = instruction.value
        elif kind == "TEMPLATE":
            template_index += 1
            templates.append(
                {
                    "name": f"template_{template_index}",
                    "key": f"Modelfile:TEMPLATE:{template_index}",
                    "line": instruction.line,
                    "text": _preview(instruction.value),
                    "text_truncated": len(instruction.value) > MAX_MODELFILE_PREVIEW,
                    "text_sha256": hashlib.sha256(instruction.value.encode("utf-8")).hexdigest(),
                    "scan": scan_plain_text(
                        instruction.value,
                        key=f"Modelfile:TEMPLATE:{template_index}",
                        name=f"template_{template_index}",
                        line_offset=instruction.line - 1,
                    ),
                }
            )
        elif kind == "SYSTEM":
            scan = scan_plain_text(
                instruction.value, key="Modelfile:SYSTEM", name="system", line_offset=instruction.line - 1
            )
            system_parts.append(
                {
                    "line": instruction.line,
                    "text": _preview(instruction.value),
                    "text_sha256": hashlib.sha256(instruction.value.encode("utf-8")).hexdigest(),
                    "scan": scan,
                }
            )
        elif kind == "MESSAGE":
            scan = scan_plain_text(
                instruction.value,
                key=f"Modelfile:MESSAGE:{instruction.name}",
                name=f"message:{instruction.name}",
                line_offset=instruction.line - 1,
            )
            messages.append(
                {
                    "role": instruction.name or "user",
                    "line": instruction.line,
                    "text": _preview(instruction.value),
                    "scan": scan,
                }
            )
            if scan["findings"]:
                other_blocks.append(
                    {
                        "kind": "MESSAGE",
                        "line": instruction.line,
                        "scan": scan,
                    }
                )
        elif kind == "ADAPTER":
            adapter = instruction.value
        elif kind == "LICENSE":
            other_blocks.append(
                {
                    "kind": "LICENSE",
                    "line": instruction.line,
                    "length": len(instruction.value),
                }
            )

    all_findings: list[dict[str, Any]] = []
    for template in templates:
        for finding in template["scan"]["findings"]:
            enriched = dict(finding)
            enriched["location"] = f"TEMPLATE ({template['name']})"
            all_findings.append(enriched)
    for part in system_parts:
        for finding in part["scan"]["findings"]:
            enriched = dict(finding)
            enriched["location"] = "SYSTEM"
            all_findings.append(enriched)
    for role_block in other_blocks:
        for finding in role_block.get("scan", {}).get("findings", []):
            enriched = dict(finding)
            enriched["location"] = str(role_block.get("kind", "MESSAGE"))
            all_findings.append(enriched)

    # De-duplicate findings that appear in both a block and the raw fallback.
    seen: set[tuple[str, str, bool, int]] = set()
    unique_findings: list[dict[str, Any]] = []
    for finding in sorted(
        all_findings,
        key=lambda f: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f["severity"], 5),
            f["line"],
        ),
    ):
        identity = (
            finding["category"],
            finding["matched"].lower(),
            finding["conditional"],
            finding["line"],
        )
        if identity in seen:
            continue
        seen.add(identity)
        unique_findings.append(finding)

    syntax_findings = [
        {
            "category": "modelfile_syntax_anomaly",
            "severity": "medium",
            "description": f"Modelfile line {error['line']}: {error['message']}.",
            "snippet": error["message"],
            "line": error["line"],
            "node": "Modelfile",
            "conditional": False,
            "rule": "modelfile_syntax",
            "matched": error["message"],
            "location": "Modelfile",
        }
        for error in parsed.errors
    ]
    unique_findings.extend(syntax_findings)

    # Fallback for text that did not parse into instructions: scan it as a plain block.
    if not parsed.instructions and text.strip():
        fallback = scan_plain_text(text, key="Modelfile", name="raw", line_offset=0)
        for finding in fallback["findings"]:
            identity = (
                finding["category"],
                finding["matched"].lower(),
                finding["conditional"],
                finding["line"],
            )
            if identity not in seen:
                enriched = dict(finding)
                enriched["location"] = "Modelfile"
                unique_findings.append(enriched)
                seen.add(identity)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    unique_findings.sort(key=lambda f: (severity_order.get(f["severity"], 5), f["line"], f["category"]))
    top = unique_findings[0]["severity"] if unique_findings else "info"
    if top == "critical":
        verdict = "MALICIOUS"
    elif top in {"high", "medium"}:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    from .template_scan import risk_from_findings

    risk_score = risk_from_findings(unique_findings)
    return {
        "format": "modelfile",
        "verdict": verdict,
        "risk_score": risk_score,
        "from": from_value,
        "adapter": adapter,
        "parameters": parameters,
        "instruction_count": len(parsed.instructions),
        "instruction_kinds": _instruction_kinds(parsed),
        "template_count": len(templates),
        "templates": templates,
        "system_blocks": system_parts,
        "messages": messages,
        "findings": unique_findings,
        "finding_count": len(unique_findings),
        "parse_errors": parsed.errors,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "char_count": len(text),
        "line_count": text.count("\n") + 1,
    }


def _instruction_kinds(parsed: Modelfile) -> dict[str, int]:
    counts: dict[str, int] = {}
    for instruction in parsed.instructions:
        counts[instruction.kind] = counts.get(instruction.kind, 0) + 1
    return dict(sorted(counts.items()))


def is_modelfile_name(name: str) -> bool:
    """Whether a file name looks like an Ollama Modelfile (used when discovering files)."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base == "modelfile" or base.startswith("modelfile.") or base.endswith(".modelfile")


def looks_like_modelfile(data: bytes) -> bool:
    """Cheap detection for local files that are not GGUF: a known Modelfile instruction near the start."""
    head = data[:4096]
    if b"\x00" in head:
        return False
    try:
        text = head.decode("utf-8", errors="ignore")
    except Exception:  # pragma: no cover - decode with errors never raises
        return False
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    pattern = r"^(?:FROM|TEMPLATE|SYSTEM|PARAMETER|MESSAGE)\b"
    return any(re.match(pattern, line, re.IGNORECASE) for line in lines)
