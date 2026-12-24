"""Visible template diffs and comparison of embedded GGUF templates with official templates.

Diffs are returned both as ordinary unified-diff text and as structured line records. Every
displayed line is made visible: control characters and invisible Unicode are escaped so a
template cannot hide additions in zero-width characters or bidirectional overrides.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from typing import Any

_HIDDEN_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_CONTEXT_LINES = 3
MAX_DIFF_LINES = 10_000
MAX_OFFICIAL_TEXT = 50_000


def visible_template_line(text: str) -> str:
    """Escape control and invisible characters so every change can be seen in the UI/PDF."""
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char == "\t":
            out.append("\\t")
        elif char == "\r":
            out.append("\\r")
        elif char == "\n":
            out.append("\\n")
        elif 32 <= code <= 126 or code >= 160 and not _HIDDEN_RE.match(char) and not 0x7F <= code <= 0x9F:
            out.append(char)
        elif _HIDDEN_RE.match(char) or code >= 160:
            out.append(f"<U+{code:04X}>")
        else:
            out.append(f"\\x{code:02x}")
    return "".join(out)


def template_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _display_line(raw: str) -> tuple[str, bool]:
    """Return the visible line without its line ending, and whether it had one."""
    had_ending = raw.endswith(("\n", "\r"))
    return visible_template_line(raw.rstrip("\r\n")), had_ending


def diff_templates(embedded: str, official: str) -> dict[str, Any]:
    """Compare an embedded template with the official template, line by line."""
    embedded = embedded if isinstance(embedded, str) else str(embedded or "")
    official = official if isinstance(official, str) else str(official or "")
    exact_equal = embedded == official
    old_lines = official.splitlines(keepends=True)
    new_lines = embedded.splitlines(keepends=True)
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    similarity = round(matcher.ratio(), 4)
    lines: list[dict[str, Any]] = []
    added = 0
    removed = 0
    newline_only = False
    truncated = False

    if not exact_equal:
        for group in matcher.get_grouped_opcodes(_CONTEXT_LINES):
            if not group:
                continue
            first, last = group[0], group[-1]
            old_start = first[1] + 1
            old_count = last[2] - first[1]
            new_start = first[3] + 1
            new_count = last[4] - first[3]
            if old_count == 0:
                old_start = max(0, old_start - 1)
            if new_count == 0:
                new_start = max(0, new_start - 1)
            lines.append(
                {
                    "kind": "hunk",
                    "old_line": None,
                    "new_line": None,
                    "text": f"@@ -{old_start},{old_count} +{new_start},{new_count} @@",
                }
            )
            for tag, i1, i2, j1, j2 in group:
                if tag == "equal":
                    for index in range(i1, i2):
                        text, _ = _display_line(old_lines[index])
                        lines.append(
                            {
                                "kind": "context",
                                "old_line": index + 1,
                                "new_line": j1 + (index - i1) + 1,
                                "text": text,
                            }
                        )
                elif tag == "delete":
                    for index in range(i1, i2):
                        text, _ = _display_line(old_lines[index])
                        lines.append(
                            {
                                "kind": "removed",
                                "old_line": index + 1,
                                "new_line": None,
                                "text": text,
                            }
                        )
                        removed += 1
                elif tag == "insert":
                    for index in range(j1, j2):
                        text, _ = _display_line(new_lines[index])
                        lines.append(
                            {
                                "kind": "added",
                                "old_line": None,
                                "new_line": index + 1,
                                "text": text,
                            }
                        )
                        added += 1
                elif tag == "replace":
                    old_items = [old_lines[index] for index in range(i1, i2)]
                    new_items = [new_lines[index] for index in range(j1, j2)]
                    old_visible = [_display_line(item) for item in old_items]
                    new_visible = [_display_line(item) for item in new_items]
                    old_same = [item[0] for item in old_visible] == [item[0] for item in new_visible]
                    for offset, index in enumerate(range(i1, i2)):
                        text, had_ending = old_visible[offset] if offset < len(old_visible) else ("", False)
                        flag = False
                        if old_same and offset < len(new_visible) and had_ending != new_visible[offset][1]:
                            flag = True
                            newline_only = True
                        lines.append(
                            {
                                "kind": "removed",
                                "old_line": index + 1,
                                "new_line": None,
                                "text": f"{text}  (line ending differs)" if flag else text,
                            }
                        )
                        removed += 1
                    for offset, index in enumerate(range(j1, j2)):
                        text, had_ending = new_visible[offset] if offset < len(new_visible) else ("", False)
                        flag = False
                        if old_same and offset < len(old_visible) and had_ending != old_visible[offset][1]:
                            flag = True
                        lines.append(
                            {
                                "kind": "added",
                                "old_line": None,
                                "new_line": index + 1,
                                "text": f"{text}  (line ending differs)" if flag else text,
                            }
                        )
                        added += 1
                if len(lines) >= MAX_DIFF_LINES:
                    truncated = True
                    break
            if truncated:
                break

    unified = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile="official",
            tofile="embedded",
            n=_CONTEXT_LINES,
        )
    )
    if exact_equal:
        summary = "Identical to the official template"
    elif newline_only:
        summary = "Same text with different line endings"
    else:
        added_word = "line" if added == 1 else "lines"
        removed_word = "line" if removed == 1 else "lines"
        summary = f"{added} {added_word} added, {removed} {removed_word} removed"
    return {
        "equal": exact_equal,
        "changed": not exact_equal,
        "similarity": similarity,
        "added_lines": added,
        "removed_lines": removed,
        "changed_lines": added + removed,
        "newline_only": newline_only,
        "summary": summary,
        "lines": lines,
        "line_count": len(lines),
        "truncated": truncated,
        "unified": unified,
        "embedded_sha256": template_sha256(embedded),
        "official_sha256": template_sha256(official),
    }


def compare_templates(
    embedded_templates: list[dict[str, Any]],
    official: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare each embedded template with the matching official template.

    ``embedded_templates`` items need ``key``, ``name`` and ``text``. ``official`` is the result
    of :func:`backend.hf_client.fetch_tokenizer_templates` plus optional ``role`` metadata.
    """
    official_templates = list((official or {}).get("templates") or [])
    comparisons: list[dict[str, Any]] = []
    matched_official: set[str] = set()
    if official_templates:
        by_name = {item.get("name", "default"): item for item in official_templates}
        default = by_name.get("default") or official_templates[0]
        for embedded in embedded_templates:
            name = str(embedded.get("name") or "default")
            chosen = by_name.get(name)
            match_kind = "exact_name"
            if chosen is None:
                chosen = default
                match_kind = "default_fallback" if name != default.get("name") else "exact_name"
            matched_official.add(str(chosen.get("name", "default")))
            diff = diff_templates(embedded.get("text", ""), chosen.get("text", ""))
            comparisons.append(
                {
                    "template_key": embedded.get("key"),
                    "template_name": name,
                    "official_name": chosen.get("name", "default"),
                    "official_key": chosen.get("key") or "tokenizer.chat_template",
                    "official_source": chosen.get("source"),
                    "match_kind": match_kind,
                    "equal": diff["equal"],
                    "diff": diff,
                }
            )
        official_only = [
            {
                "name": item.get("name", "default"),
                "key": item.get("key") or "tokenizer.chat_template",
                "source": item.get("source"),
                "sha256": template_sha256(item.get("text", "")),
                "char_count": len(item.get("text", "")),
            }
            for item in official_templates
            if str(item.get("name", "default")) not in matched_official
        ]
        changed = sum(1 for item in comparisons if not item["equal"])
        status = "compared"
        identical = changed == 0 and not official_only
        note = (
            "All embedded templates match the official templates."
            if identical
            else (
                f"{changed} embedded template{'s' if changed != 1 else ''} differ from the official template."
            )
        )
    else:
        comparisons = [
            {
                "template_key": embedded.get("key"),
                "template_name": embedded.get("name", "default"),
                "official_name": None,
                "official_key": None,
                "official_source": None,
                "match_kind": "none",
                "equal": False,
                "diff": None,
            }
            for embedded in embedded_templates
        ]
        official_only = []
        changed = 0
        identical = False
        status = "unavailable"
        note = "No official chat template was found in the original model's tokenizer files."

    official_summary = None
    if official:
        official_summary = {
            "model_id": official.get("model_id"),
            "role": official.get("role"),
            "repository": official.get("repository"),
            "source_files": list(official.get("files") or []),
            "queried": list(official.get("queried") or []),
            "templates": [
                {
                    "name": item.get("name", "default"),
                    "key": item.get("key") or "tokenizer.chat_template",
                    "source": item.get("source"),
                    "sha256": template_sha256(item.get("text", "")),
                    "char_count": len(item.get("text", "")),
                    "text": item.get("text", "")[:MAX_OFFICIAL_TEXT],
                    "text_truncated": len(item.get("text", "")) > MAX_OFFICIAL_TEXT,
                }
                for item in official_templates
            ],
        }
    return {
        "status": status,
        "official": official_summary,
        "official_found": bool(official_templates),
        "comparisons": comparisons,
        "official_only": official_only,
        "changed_count": changed,
        "identical": identical,
        "note": note,
    }
