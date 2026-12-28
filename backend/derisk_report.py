"""Render a DE-risk scan as a PDF report in the same visual language as the AIBOM report.

The cover shows the verdict and risk score, followed by numbered sections for the scan summary,
GGUF layout, embedded templates, visible official-template diffs, findings, the findings record
and verification. The complete machine-readable scan is embedded as ``derisk.json``.
"""

from __future__ import annotations

import io
import json
import re
from typing import Any

from . import __version__
from .report import (
    A4_HEIGHT,
    A4_WIDTH,
    BAD_INK,
    BOTTOM_MARGIN,
    CONTENT_WIDTH,
    INK_3,
    MARGIN_X,
    MM,
    OK_INK,
    RULE,
    SIGNAL_INK,
    TOP_MARGIN,
    _decorate_cover,
    _grid_table,
    _hairline,
    _kv_table,
    _make_score_bar,
    _markup,
    _mono,
    _numbered_canvas,
    _paragraph,
    _register_fonts,
    _safe_text,
    _section,
    _styles,
)

MAX_PDF_FINDINGS = 60
MAX_PDF_TEMPLATE_TEXT = 500

VERDICT_LABELS = {
    "MALICIOUS": "Malicious",
    "SUSPICIOUS": "Suspicious",
    "INCOMPLETE": "Incomplete",
    "CLEAN": "Clean",
    "ERROR": "Error",
}


def derisk_report_filename(target: str) -> str:
    """A safe ASCII download name, for example ``org-model-derisk.pdf``."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", target or "scan").strip("-._") or "scan"
    return f"{slug[:120]}-derisk.pdf"


def _fmt_bytes(value: Any) -> str:
    try:
        size = int(value)
    except (TypeError, ValueError):
        return "unknown"
    amount = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if amount < 1024:
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} TB"


def _fmt_date(value: Any) -> str:
    if not isinstance(value, str) or not value:
        return "not reported"
    return value[:10]


def _fmt_count(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "not reported"


def _verdict_style(styles: dict[str, Any], verdict: str) -> Any:
    if verdict == "MALICIOUS":
        return styles["pill_bad"]
    if verdict in {"SUSPICIOUS", "ERROR"}:
        return styles["pill_warn"]
    if verdict == "INCOMPLETE":
        return styles["pill_warn"]
    return styles["pill_ok"]


def _verdict_cell(styles: dict[str, Any], verdict: str) -> Any:
    from reportlab.platypus import Paragraph

    return Paragraph(
        _markup(verdict, "CloudyMono-Medium"),
        _verdict_style(styles, verdict),
    )


def _extended_styles() -> dict[str, Any]:
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle

    styles = _styles()
    styles["pill_warn"] = ParagraphStyle(
        "pill_warn",
        parent=styles["pill_bad"],
        textColor=colors.HexColor(SIGNAL_INK),
    )
    styles["diff_add"] = ParagraphStyle(
        "diff_add", parent=styles["cell_mono"], textColor=colors.HexColor(OK_INK)
    )
    styles["diff_del"] = ParagraphStyle(
        "diff_del", parent=styles["cell_mono"], textColor=colors.HexColor(BAD_INK)
    )
    styles["diff_context"] = ParagraphStyle(
        "diff_context", parent=styles["cell_mono"], textColor=colors.HexColor(INK_3)
    )
    styles["diff_hunk"] = ParagraphStyle(
        "diff_hunk", parent=styles["cell_mono"], textColor=colors.HexColor(SIGNAL_INK)
    )
    return styles


def _decorate_body(target: str) -> Any:
    from reportlab.lib import colors

    def draw(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("CloudyMono-Medium", 6.8)
        canvas.setFillColor(colors.HexColor(INK_3))
        canvas.drawString(MARGIN_X, A4_HEIGHT - 13 * MM, "DE-RISK SCAN")
        canvas.setFont("CloudyMono", 6.8)
        canvas.drawRightString(A4_WIDTH - MARGIN_X, A4_HEIGHT - 13 * MM, _safe_text(target, "CloudyMono"))
        canvas.setStrokeColor(colors.HexColor(RULE))
        canvas.setLineWidth(0.6)
        canvas.line(MARGIN_X, A4_HEIGHT - 16 * MM, A4_WIDTH - MARGIN_X, A4_HEIGHT - 16 * MM)
        canvas.line(MARGIN_X, 14 * MM, A4_WIDTH - MARGIN_X, 14 * MM)
        canvas.restoreState()

    return draw


def _cover(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer, Table, TableStyle

    metadata = scan.get("metadata") or {}
    verdict = str(scan.get("verdict", "ERROR"))
    risk = int(scan.get("risk_score") or 0)
    target = str(scan.get("target") or "scan")
    model_id = scan.get("model_id")
    title = re.split(r"[\\/]", str(model_id or target))[-1]
    summary = scan.get("summary") or {}
    base_models = metadata.get("base_models") or []
    flow: list[Any] = [
        Spacer(1, 6),
        _paragraph("DE-RISK SCAN  ·  GGUF AND CHAT TEMPLATE SAFETY", styles["kicker"]),
        _paragraph(_markup(title, "CloudySerif"), styles["title"]),
        _paragraph(_mono(model_id or target, 9.5), styles["subtitle"]),
        _paragraph(
            _markup(
                "Inspects GGUF metadata and chat templates, Ollama Modelfiles, model cards and metadata, "
                "SafeTensors headers, static pickle/PyTorch archive contents, repository commit history "
                "for file-swap tests, linked browser-recon scripts, alignment padding and trailing data.",
                "CloudySerif-Italic",
            ),
            styles["lead"],
        ),
        Spacer(1, 12),
    ]
    left = [
        _paragraph(_markup("VERDICT AND RISK SCORE", "CloudyMono-Medium"), styles["label"]),
        Spacer(1, 4),
        _paragraph(
            f'<font name="CloudyMono-Medium" size="19" color="{SIGNAL_INK}">'
            f"{_markup(verdict, 'CloudyMono-Medium')}</font>",
            styles["score_label"],
        ),
        Spacer(1, 2),
        _paragraph(
            f'<font name="CloudySerif">{risk}</font>'
            f'<font name="CloudyMono" size="11" color="{INK_3}"> / 100 risk</font>',
            styles["score"],
        ),
        _paragraph(_markup(VERDICT_LABELS.get(verdict, verdict), "CloudySans-Medium"), styles["score_label"]),
    ]
    facts = _kv_table(
        [
            ("Kind", _markup("Hugging Face model" if scan.get("kind") == "hf" else "Local file")),
            ("Files", _markup(str(summary.get("file_count", 0)))),
            ("Templates", _markup(str(summary.get("template_count", 0)))),
            ("Findings", _markup(str(summary.get("finding_count", 0)))),
            (
                "Downloads",
                _markup(_fmt_count(metadata.get("downloads")) if scan.get("kind") == "hf" else "n/a"),
            ),
            (
                "GGUF author",
                _markup((scan.get("record") or {}).get("gguf_author") or "not reported"),
            ),
            ("Base model", _mono(base_models[0] if base_models else "not declared")),
        ],
        label_width=25 * MM,
        total_width=CONTENT_WIDTH * 0.6,
        styles=styles,
    )
    table = Table([[left, facts]], colWidths=[CONTENT_WIDTH * 0.4, CONTENT_WIDTH * 0.6], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    flow.append(table)
    flow.append(Spacer(1, 12))
    flow.append(_score_bar_row(risk))
    flow.append(Spacer(1, 46 * MM))
    flow.append(_hairline(CONTENT_WIDTH, RULE, 0.8))
    flow.append(Spacer(1, 8))
    flow.append(
        _paragraph(
            _mono(f"Scanned     {scan.get('scanned_at', '')}", 7.2),
            styles["toc"],
        )
    )
    flow.append(Spacer(1, 14))
    contents = [
        ("01", "Scan summary"),
        ("02", "Files, artifacts and layout"),
        ("03", "Chat templates"),
        ("04", "Official template comparison"),
        ("05", "Findings"),
        ("06", "Trailing data and padding"),
        ("07", "Findings record"),
        ("08", "Clean copy and verification"),
    ]
    rows = []
    for index in range(0, len(contents), 2):
        pair = contents[index : index + 2]
        rows.append(
            [
                _paragraph(
                    f'<font name="CloudyMono-Medium" color="{SIGNAL_INK}">{num}</font>'
                    f"&nbsp;&nbsp;{_markup(caption)}",
                    styles["body"],
                )
                for num, caption in pair
            ]
        )
    toc = Table(rows, colWidths=[CONTENT_WIDTH / 2, CONTENT_WIDTH / 2], hAlign="LEFT")
    toc.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    flow.append(toc)
    flow.append(Spacer(1, 16))
    flow.append(
        _paragraph(
            "The complete scan JSON is embedded in this PDF as the attachment "
            + _mono("derisk.json", 7.4)
            + ".",
            styles["small"],
        )
    )
    return flow


def _score_bar_row(score: int) -> Any:
    from reportlab.platypus import Table, TableStyle

    table = Table([[_make_score_bar(score, CONTENT_WIDTH)]], colWidths=[CONTENT_WIDTH], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


def _summary_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer

    metadata = scan.get("metadata") or {}
    summary = scan.get("summary") or {}
    rows = [
        ("Target", _markup(scan.get("target") or "unknown")),
        ("Verdict", _markup(scan.get("verdict") or "ERROR")),
        ("Risk score", _markup(f"{scan.get('risk_score', 0)} / 100")),
        ("Scanned at", _markup(scan.get("scanned_at") or "unknown")),
        ("Kind", _markup("Hugging Face model" if scan.get("kind") == "hf" else "Local file")),
        ("Hub author", _markup(metadata.get("hub_author") or "n/a")),
        ("GGUF author", _markup((scan.get("record") or {}).get("gguf_author") or "not reported")),
        ("Created", _markup(_fmt_date(metadata.get("created_at")))),
        ("Surfaced", _markup(_fmt_date(metadata.get("surfaced_at")))),
        ("Downloads", _markup(_fmt_count(metadata.get("downloads")) if scan.get("kind") == "hf" else "n/a")),
        ("Base models", _mono(", ".join(metadata.get("base_models") or []) or "not declared")),
    ]
    flow: list[Any] = [_kv_table(rows, 32 * MM, CONTENT_WIDTH, styles), Spacer(1, 8)]
    images = [
        ("Files scanned", summary.get("file_count", 0)),
        ("GGUF files", summary.get("gguf_count", 0)),
        ("Modelfiles", summary.get("modelfile_count", 0)),
        ("Templates", summary.get("template_count", 0)),
        ("Malicious templates", summary.get("malicious_templates", 0)),
        ("Findings", summary.get("finding_count", 0)),
        ("Files with trailing data", summary.get("trailing_data_files", 0)),
    ]
    flow.append(
        _paragraph(
            _markup(
                " · ".join(f"{label}: {value}" for label, value in images),
                "CloudyMono",
            ),
            styles["small"],
        )
    )
    notes = list(scan.get("notes") or [])
    if notes:
        flow.append(Spacer(1, 8))
        flow.append(_paragraph(_markup("Scan notes", "CloudySans-Medium"), styles["body_strong"]))
        for note in notes:
            flow.append(_paragraph(_markup(note), styles["body"]))
    flow.append(Spacer(1, 10))
    return flow


def _files_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    files = scan.get("files") or []
    if not files:
        return [_paragraph(_markup("No files were scanned."), styles["body"]), Spacer(1, 10)]
    rows = []
    for item in files[:40]:
        rows.append(
            [
                Paragraph(_mono(item.get("name", ""), 7.0), styles["cell_mono"]),
                Paragraph(_markup(str(item.get("format", "unknown"))), styles["cell"]),
                _verdict_cell(styles, str(item.get("verdict", "ERROR"))),
                Paragraph(_markup(str(item.get("risk_score", 0))), styles["cell"]),
                Paragraph(_markup(_fmt_bytes(item.get("size"))), styles["cell"]),
                Paragraph(_mono(item.get("sha256") or "—", 6.6), styles["cell_mono"]),
            ]
        )
    flow: list[Any] = [
        _grid_table(
            ["File", "Format", "Verdict", "Risk", "Size", "SHA-256"],
            rows,
            [
                0.30 * CONTENT_WIDTH,
                0.10 * CONTENT_WIDTH,
                0.14 * CONTENT_WIDTH,
                0.08 * CONTENT_WIDTH,
                0.12 * CONTENT_WIDTH,
                0.26 * CONTENT_WIDTH,
            ],
            styles,
        ),
        Spacer(1, 8),
    ]
    for item in files:
        metadata = item.get("gguf") or {}
        if not metadata:
            if item.get("error"):
                flow.append(
                    _paragraph(
                        _markup(f"{item.get('name')}: {item.get('error')}", "CloudySans"),
                        styles["small"],
                    )
                )
            continue
        flow.append(
            _paragraph(
                _markup(f"{item.get('name')} — GGUF container", "CloudySans-Medium"), styles["body_strong"]
            )
        )
        rows = [
            ("Size", _markup(_fmt_bytes(item.get("size")))),
            ("Version / alignment", _mono(f"v{metadata.get('version')} / {metadata.get('alignment')} bytes")),
            (
                "Tensors / metadata",
                _mono(f"{metadata.get('tensor_count')} / {metadata.get('metadata_count')}"),
            ),
            ("Quantization", _markup(", ".join(metadata.get("quant_types") or []) or "unknown")),
            ("GGUF author", _markup(metadata.get("author") or "not reported")),
            ("Architecture", _markup(metadata.get("architecture") or "not reported")),
            (
                "Duplicate keys",
                _markup(
                    ", ".join(
                        f"{key} x{count}" for key, count in (metadata.get("duplicate_keys") or {}).items()
                    )
                    or "none"
                ),
            ),
            ("Layout complete", _markup("yes" if metadata.get("complete") else "no")),
        ]
        flow.append(_kv_table(rows, 34 * MM, CONTENT_WIDTH, styles))
        flow.append(Spacer(1, 8))
    for item in files:
        if item.get("format") in {"gguf", "modelfile"}:
            continue
        details = item.get("details") or []
        if not details:
            continue
        flow.append(
            _paragraph(
                _markup(f"{item.get('name')} ? {item.get('format', 'artifact')}", "CloudySans-Medium"),
                styles["body_strong"],
            )
        )
        rows = [
            (
                str(detail.get("label", "")),
                _mono(str(detail.get("value", "")), 6.8)
                if detail.get("mono")
                else _markup(str(detail.get("value", ""))),
            )
            for detail in details[:14]
        ]
        flow.append(_kv_table(rows, 36 * MM, CONTENT_WIDTH, styles))
        flow.append(Spacer(1, 8))
    for item in files:
        if item.get("format") == "modelfile":
            modelfile = item.get("modelfile") or {}
            flow.append(
                _paragraph(
                    _markup(f"{item.get('name')} — Ollama Modelfile", "CloudySans-Medium"),
                    styles["body_strong"],
                )
            )
            rows = [
                ("FROM", _mono(modelfile.get("from") or "not set")),
                ("Adapter", _mono(modelfile.get("adapter") or "none")),
                ("Instructions", _markup(str(modelfile.get("instruction_count", 0)))),
                (
                    "Instruction kinds",
                    _mono(
                        ", ".join(
                            f"{key} x{value}"
                            for key, value in (modelfile.get("instruction_kinds") or {}).items()
                        )
                        or "none"
                    ),
                ),
            ]
            flow.append(_kv_table(rows, 34 * MM, CONTENT_WIDTH, styles))
            flow.append(Spacer(1, 8))
    return flow


def _templates_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    templates = [
        (item, template) for item in scan.get("files") or [] for template in item.get("templates") or []
    ]
    if not templates:
        return [
            _paragraph(_markup("No chat templates were found in the scanned files."), styles["body"]),
            Spacer(1, 10),
        ]
    rows = []
    for item, template in templates:
        rows.append(
            [
                Paragraph(_mono(item.get("name", ""), 7.0), styles["cell_mono"]),
                Paragraph(_mono(str(template.get("key") or ""), 6.8), styles["cell_mono"]),
                Paragraph(_markup(str(template.get("name") or "default")), styles["cell"]),
                _verdict_cell(styles, str(template.get("verdict", "CLEAN"))),
                Paragraph(_markup(str(template.get("risk_score", 0))), styles["cell"]),
                Paragraph(_mono(template.get("sha256") or "—", 6.5), styles["cell_mono"]),
            ]
        )
    flow: list[Any] = [
        _grid_table(
            ["File", "Template key", "Name", "Verdict", "Risk", "SHA-256"],
            rows,
            [
                0.18 * CONTENT_WIDTH,
                0.26 * CONTENT_WIDTH,
                0.13 * CONTENT_WIDTH,
                0.14 * CONTENT_WIDTH,
                0.07 * CONTENT_WIDTH,
                0.22 * CONTENT_WIDTH,
            ],
            styles,
        ),
        Spacer(1, 8),
    ]
    for _item, template in templates:
        flow.append(
            _paragraph(
                _markup(f"{template.get('key')} ({template.get('name')})", "CloudySans-Medium"),
                styles["body_strong"],
            )
        )
        text = str(template.get("text") or "")
        preview = text[:MAX_PDF_TEMPLATE_TEXT]
        flow.append(
            Paragraph(_mono(preview + ("…" if len(text) > len(preview) else ""), 6.8), styles["cell_mono"])
        )
        parse_errors = template.get("parse_errors") or []
        if parse_errors:
            flow.append(
                _paragraph(
                    _markup(
                        "Parse issues: "
                        + "; ".join(
                            f"line {err.get('line')}: {err.get('message')}" for err in parse_errors[:5]
                        )
                    ),
                    styles["small"],
                )
            )
        flow.append(Spacer(1, 8))
    return flow


def _diff_styles(styles: dict[str, Any]) -> dict[str, Any]:
    return {
        "added": styles["diff_add"],
        "removed": styles["diff_del"],
        "context": styles["diff_context"],
        "hunk": styles["diff_hunk"],
    }


def _comparison_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    files = [item for item in scan.get("files") or [] if item.get("comparison")]
    if not files:
        return [
            _paragraph(_markup("No official-template comparison was available."), styles["body"]),
            Spacer(1, 10),
        ]
    flow: list[Any] = []
    diff_styles = _diff_styles(styles)
    for item in files:
        comparison = item.get("comparison") or {}
        official = comparison.get("official") or {}
        flow.append(
            _paragraph(
                _markup(f"{item.get('name')} — {comparison.get('note', '')}", "CloudySans-Medium"),
                styles["body_strong"],
            )
        )
        if official:
            rows = [
                ("Official model", _mono(official.get("model_id") or "not identified")),
                ("Role", _markup(official.get("role") or "unknown")),
                ("Source files", _mono(", ".join(official.get("source_files") or []) or "none")),
                ("Status", _markup(str(comparison.get("status") or "unknown"))),
            ]
            flow.append(_kv_table(rows, 34 * MM, CONTENT_WIDTH, styles))
            flow.append(Spacer(1, 6))
        for comp in comparison.get("comparisons") or []:
            diff = comp.get("diff")
            flow.append(
                _paragraph(
                    _markup(
                        f"{comp.get('template_key')} vs official "
                        f"{comp.get('official_name') or 'unavailable'}",
                        "CloudySans-Medium",
                    ),
                    styles["body_strong"],
                )
            )
            if not diff:
                flow.append(
                    _paragraph(
                        _markup("No official template was found to compare against.", "CloudySans"),
                        styles["small"],
                    )
                )
                continue
            flow.append(
                _paragraph(
                    _markup(
                        f"{diff.get('summary', '')} · similarity {diff.get('similarity', 0):.1%}",
                        "CloudyMono",
                    ),
                    styles["small"],
                )
            )
            diff_rows: list[list[Any]] = []
            for line in diff.get("lines") or []:
                kind = str(line.get("kind"))
                marker = {"added": "+", "removed": "-", "hunk": "@", "context": " "}.get(kind, " ")
                style = diff_styles.get(kind, styles["diff_context"])
                number = line.get("new_line") if kind == "added" else line.get("old_line")
                diff_rows.append(
                    [
                        Paragraph(_mono(marker, 6.8), style),
                        Paragraph(
                            _markup(number if number is not None else "", "CloudyMono"), styles["cell_mono"]
                        ),
                        Paragraph(_markup(line.get("text", ""), "CloudyMono"), style),
                    ]
                )
            if diff_rows:
                flow.append(
                    _grid_table(
                        ["", "Line", "Template text"],
                        diff_rows,
                        [0.06 * CONTENT_WIDTH, 0.10 * CONTENT_WIDTH, 0.84 * CONTENT_WIDTH],
                        styles,
                    )
                )
            flow.append(Spacer(1, 6))
        official_only = comparison.get("official_only") or []
        if official_only:
            flow.append(
                _paragraph(
                    _markup(
                        "Official templates not embedded in the GGUF: "
                        + ", ".join(str(item.get("name")) for item in official_only)
                    ),
                    styles["small"],
                )
            )
        flow.append(Spacer(1, 8))
    return flow


def _findings_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    findings = scan.get("findings") or []
    if not findings:
        return [_paragraph(_markup("No findings were recorded."), styles["body"]), Spacer(1, 10)]
    rows = []
    for finding in findings[:MAX_PDF_FINDINGS]:
        location = finding.get("template_name") or finding.get("template_key") or "file"
        if finding.get("line"):
            location = f"{location}:{finding.get('line')}"
        rows.append(
            [
                _verdict_cell(styles, str(finding.get("severity", "medium")).upper()),
                Paragraph(_markup(str(finding.get("category", "")), "CloudyMono"), styles["cell_mono"]),
                Paragraph(_markup(str(finding.get("file") or ""), "CloudyMono"), styles["cell_mono"]),
                Paragraph(_markup(str(location), "CloudyMono"), styles["cell_mono"]),
                Paragraph(_markup(str(finding.get("description", ""))), styles["cell"]),
                Paragraph(_markup(str(finding.get("snippet", ""))), styles["cell_mono"]),
            ]
        )
    flow: list[Any] = [
        _grid_table(
            ["Severity", "Category", "File", "Location", "Description", "Snippet"],
            rows,
            [
                0.10 * CONTENT_WIDTH,
                0.17 * CONTENT_WIDTH,
                0.15 * CONTENT_WIDTH,
                0.13 * CONTENT_WIDTH,
                0.25 * CONTENT_WIDTH,
                0.20 * CONTENT_WIDTH,
            ],
            styles,
        )
    ]
    hidden = len(findings) - MAX_PDF_FINDINGS
    if hidden > 0:
        flow.append(Spacer(1, 4))
        flow.append(
            _paragraph(_markup(f"{hidden} more findings are listed in the embedded JSON."), styles["small"])
        )
    flow.append(Spacer(1, 10))
    return flow


def _layout_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer

    files = [item for item in scan.get("files") or [] if item.get("layout")]
    if not files:
        return [
            _paragraph(_markup("No GGUF layout information was available."), styles["body"]),
            Spacer(1, 10),
        ]
    flow: list[Any] = []
    for item in files:
        layout = item.get("layout") or {}
        if layout.get("header_scanned") is False:
            flow.append(
                _paragraph(
                    _markup(f"{item.get('name')} ? GGUF header not parsed", "CloudySans-Medium"),
                    styles["body_strong"],
                )
            )
            flow.append(
                _paragraph(
                    _markup(
                        "The file metadata exceeded the bounded remote metadata budget. Its template was "
                        "scanned from Hugging Face GGUF metadata when available; tensor layout and trailing "
                        "data were not verified. The result is INCOMPLETE unless template findings raise it."
                    ),
                    styles["small"],
                )
            )
            flow.append(Spacer(1, 8))
            continue
        alignment = layout.get("alignment_padding") or {}
        gaps = layout.get("inter_tensor_gaps") or {}
        trailing = layout.get("trailing_data") or {}
        rows = [
            (
                "Weights end",
                _mono(f"byte {layout.get('weights_end', 0):,} of {layout.get('file_size', 0):,}"),
            ),
            ("Weight bytes", _markup(_fmt_bytes(layout.get("weight_bytes")))),
            (
                "Alignment padding",
                _markup(
                    f"{_fmt_bytes(alignment.get('length'))}; non-zero "
                    + str(
                        alignment.get("nonzero_bytes")
                        if alignment.get("nonzero_bytes") is not None
                        else "not scanned"
                    )
                ),
            ),
            (
                "Inter-tensor gaps",
                _markup(
                    f"{gaps.get('count', 0)} gap(s), {_fmt_bytes(gaps.get('total_bytes'))}; non-zero "
                    f"{gaps.get('nonzero_bytes') if gaps.get('nonzero_bytes') is not None else 'not scanned'}"
                ),
            ),
            (
                "Trailing data",
                _markup(
                    f"{_fmt_bytes(trailing.get('length'))} appended, non-zero "
                    + str(
                        trailing.get("nonzero_bytes")
                        if trailing.get("nonzero_bytes") is not None
                        else "not fully scanned"
                    )
                )
                if trailing.get("present")
                else _markup("none"),
            ),
            ("Signatures", _markup(", ".join(trailing.get("signatures") or []) or "none")),
            ("Preview", _mono(trailing.get("preview") or alignment.get("preview") or "—", 6.6)),
        ]
        flow.append(
            _paragraph(_markup(f"{item.get('name')} — layout", "CloudySans-Medium"), styles["body_strong"])
        )
        flow.append(_kv_table(rows, 36 * MM, CONTENT_WIDTH, styles))
        if trailing.get("present") and not trailing.get("complete"):
            flow.append(
                _paragraph(
                    _markup(
                        "Remote end-of-file analysis is based on bounded samples; the full trailing "
                        "region was not downloaded."
                    ),
                    styles["small"],
                )
            )
        flow.append(Spacer(1, 8))
    return flow


def _record_section(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    record = scan.get("record") or {}
    rows = [
        ("Model id", _mono(record.get("model_id") or "local file")),
        ("Kind / target", _mono(str(record.get("target") or ""))),
        ("Verdict", _markup(str(record.get("verdict") or "unknown"))),
        ("Created date", _markup(_fmt_date(record.get("created_at")))),
        ("Surfaced date", _markup(_fmt_date(record.get("surfaced_at")))),
        ("Downloads", _markup(_fmt_count(record.get("downloads")))),
        ("Hub author", _markup(record.get("hub_author") or "n/a")),
        ("GGUF author", _markup(record.get("gguf_author") or "not reported")),
        ("Flagged files", _mono(", ".join(record.get("flagged_files") or []) or "none")),
    ]
    flow: list[Any] = [_kv_table(rows, 34 * MM, CONTENT_WIDTH, styles), Spacer(1, 8)]
    indicators = scan.get("indicators") or record.get("indicators") or []
    if indicators:
        indicator_rows = []
        for indicator in indicators[:50]:
            indicator_rows.append(
                [
                    Paragraph(_markup(str(indicator.get("type", ""))), styles["cell_mono"]),
                    Paragraph(_markup(str(indicator.get("value", ""))), styles["cell_mono"]),
                    Paragraph(_markup(str(indicator.get("category", ""))), styles["cell"]),
                    Paragraph(_markup(str(indicator.get("source", ""))), styles["cell_mono"]),
                ]
            )
        flow.append(
            _paragraph(_markup("Indicators of compromise", "CloudySans-Medium"), styles["body_strong"])
        )
        flow.append(
            _grid_table(
                ["Type", "Value", "Category", "Source"],
                indicator_rows,
                [0.15 * CONTENT_WIDTH, 0.43 * CONTENT_WIDTH, 0.18 * CONTENT_WIDTH, 0.24 * CONTENT_WIDTH],
                styles,
            )
        )
        flow.append(Spacer(1, 8))
    templates = record.get("malicious_templates") or []
    if not templates:
        flow.append(
            _paragraph(
                _markup("No malicious or suspicious chat templates were recorded."),
                styles["small"],
            )
        )
        flow.append(Spacer(1, 10))
        return flow
    table_rows = []
    for template in templates[:30]:
        table_rows.append(
            [
                Paragraph(_mono(str(template.get("template_key") or ""), 6.8), styles["cell_mono"]),
                Paragraph(_markup(str(template.get("template_name") or "")), styles["cell"]),
                _verdict_cell(styles, str(template.get("verdict", "SUSPICIOUS"))),
                Paragraph(_markup(", ".join(template.get("categories") or [])), styles["cell_mono"]),
                Paragraph(_mono(template.get("sha256") or "—", 6.5), styles["cell_mono"]),
            ]
        )
    flow.append(
        _grid_table(
            ["Template key", "Name", "Verdict", "Categories", "SHA-256"],
            table_rows,
            [
                0.28 * CONTENT_WIDTH,
                0.14 * CONTENT_WIDTH,
                0.15 * CONTENT_WIDTH,
                0.25 * CONTENT_WIDTH,
                0.18 * CONTENT_WIDTH,
            ],
            styles,
        )
    )
    flow.append(Spacer(1, 6))
    for template in templates[:5]:
        text = str(template.get("text") or "")
        if not text:
            continue
        flow.append(
            _paragraph(
                _markup(f"Captured template: {template.get('template_key')}", "CloudySans-Medium"),
                styles["body_strong"],
            )
        )
        preview = text[:400]
        flow.append(
            Paragraph(_mono(preview + ("…" if len(preview) < len(text) else ""), 6.8), styles["cell_mono"])
        )
        flow.append(Spacer(1, 4))
    flow.append(Spacer(1, 10))
    return flow


def _verification(styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer

    steps = [
        "Treat a MALICIOUS or SUSPICIOUS verdict as untrusted until the flagged template or trailing data "
        "has been removed and the clean copy has been compared with the original tensor hashes.",
        "Download a clean copy from the DE-risk clean-copy endpoint with tokenizer.chat_template removed "
        "or replaced by the official template. Tensor payloads and relative offsets are preserved; padding "
        "is zeroed and bytes after the weights are dropped.",
        "Re-scan the rebuilt file. The clean copy should report no template findings, no trailing data and "
        "zeroed alignment/inter-tensor padding.",
        "Repository checks statically inspect SafeTensors headers (bounds, overlaps, dtypes, shapes, "
        "padding), "
        "pickle opcodes and PyTorch ZIP members without executing them, model-card/metadata injection and "
        "SSRF/exfiltration indicators, commit-history file swaps, and linked Space scripts.",
        "For remote scans, INCOMPLETE means only the header and bounded end-of-file samples were read; "
        "weight payloads were not downloaded or verified.",
        "DE-risk borrows concepts and rule categories from GGUF Radar (Root0ne/gguf-radar, MIT; rules and "
        "assets CC BY 4.0). Parsing, diffing and sanitization are implemented in this repository.",
        "This report is a technical scan of metadata, templates and padding. It is not a guarantee that a "
        "model is safe, nor legal or procurement advice.",
    ]
    return [
        *_bullets(steps, styles),
        Spacer(1, 10),
    ]


def _bullets(items: list[str], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph

    return [Paragraph(_markup(item), styles["bullet"], bulletText="\u2013") for item in items]


def _body(scan: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer

    flow: list[Any] = []
    flow += _section("01", "Scan summary", styles, _summary_section(scan, styles))
    flow += _section("02", "Files, artifacts and layout", styles, _files_section(scan, styles))
    flow += _section("03", "Chat templates", styles, _templates_section(scan, styles))
    flow += _section("04", "Official template comparison", styles, _comparison_section(scan, styles))
    flow += _section("05", "Findings", styles, _findings_section(scan, styles))
    flow.append(Spacer(1, 6))
    flow += _section("06", "Trailing data and padding", styles, _layout_section(scan, styles))
    flow += _section("07", "Findings record", styles, _record_section(scan, styles))
    flow += _section("08", "Clean copy and verification", styles, _verification(styles))
    return flow


def _batch_body(batch: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    summary = batch.get("summary") or {}
    scans = batch.get("scans") or []
    summary_rows = [
        ("Models requested", _markup(str(batch.get("requested", len(scans))))),
        (
            "Verdicts",
            _mono(
                ", ".join(f"{key} {value}" for key, value in (summary.get("verdicts") or {}).items())
                or "none"
            ),
        ),
        ("Flagged records", _markup(str(summary.get("flagged_records", len(batch.get("records") or []))))),
        ("Scanned at", _markup(batch.get("scanned_at") or "")),
    ]
    rows = []
    for scan in scans:
        rows.append(
            [
                Paragraph(
                    _mono(str(scan.get("model_id") or scan.get("target") or ""), 7.0), styles["cell_mono"]
                ),
                _verdict_cell(styles, str(scan.get("verdict", "ERROR"))),
                Paragraph(_markup(str(scan.get("risk_score", 0))), styles["cell"]),
                Paragraph(_markup(str((scan.get("summary") or {}).get("file_count", 0))), styles["cell"]),
                Paragraph(
                    _markup(", ".join(str(f.get("category")) for f in (scan.get("findings") or [])[:4])),
                    styles["cell_mono"],
                ),
            ]
        )
    record_rows = []
    for record in batch.get("records") or []:
        record_rows.append(
            [
                Paragraph(
                    _mono(str(record.get("model_id") or record.get("target") or ""), 7.0), styles["cell_mono"]
                ),
                _verdict_cell(styles, str(record.get("verdict", "SUSPICIOUS"))),
                Paragraph(_markup(_fmt_count(record.get("downloads"))), styles["cell"]),
                Paragraph(_markup(_fmt_date(record.get("surfaced_at"))), styles["cell"]),
                Paragraph(_markup(str(record.get("gguf_author") or "not reported")), styles["cell"]),
                Paragraph(_markup(str(len(record.get("malicious_templates") or []))), styles["cell"]),
            ]
        )
    flow: list[Any] = []
    flow += _section(
        "01",
        "Batch summary",
        styles,
        [_kv_table(summary_rows, 36 * MM, CONTENT_WIDTH, styles), Spacer(1, 10)],
    )
    files_section: list[Any] = []
    if rows:
        files_section.append(
            _grid_table(
                ["Model", "Verdict", "Risk", "Files", "Top findings"],
                rows,
                [
                    0.36 * CONTENT_WIDTH,
                    0.14 * CONTENT_WIDTH,
                    0.08 * CONTENT_WIDTH,
                    0.08 * CONTENT_WIDTH,
                    0.34 * CONTENT_WIDTH,
                ],
                styles,
            )
        )
    else:
        files_section.append(_paragraph(_markup("No scans were completed."), styles["body"]))
    files_section.append(Spacer(1, 10))
    flow += _section("02", "Model verdicts", styles, files_section)
    record_section: list[Any] = []
    if record_rows:
        record_section.append(
            _grid_table(
                ["Malicious model id", "Verdict", "Downloads", "Surfaced", "GGUF author", "Templates"],
                record_rows,
                [
                    0.34 * CONTENT_WIDTH,
                    0.14 * CONTENT_WIDTH,
                    0.12 * CONTENT_WIDTH,
                    0.13 * CONTENT_WIDTH,
                    0.15 * CONTENT_WIDTH,
                    0.12 * CONTENT_WIDTH,
                ],
                styles,
            )
        )
    else:
        record_section.append(
            _paragraph(_markup("No malicious or suspicious models were recorded."), styles["body"])
        )
    record_section.append(Spacer(1, 10))
    flow += _section("03", "Findings record", styles, record_section)
    flow += _section("04", "Verification", styles, _verification(styles))
    return flow


def _batch_cover(batch: dict[str, Any], styles: dict[str, Any]) -> list[Any]:
    from reportlab.platypus import Spacer, Table, TableStyle

    summary = batch.get("summary") or {}
    flagged = summary.get("flagged_records", len(batch.get("records") or []))
    flow: list[Any] = [
        Spacer(1, 6),
        _paragraph("DE-RISK SCAN  ·  HUGGING FACE BATCH", styles["kicker"]),
        _paragraph("Batch model scan", styles["title"]),
        _paragraph(_mono(f"{batch.get('count', 0)} models", 9.5), styles["subtitle"]),
        _paragraph(
            _markup(
                "Bounded remote scans of several Hugging Face GGUF repositories, with malicious model "
                "ids, templates, surfaced dates, downloads and GGUF authors recorded.",
                "CloudySerif-Italic",
            ),
            styles["lead"],
        ),
        Spacer(1, 12),
    ]
    left = [
        _paragraph(_markup("FLAGGED", "CloudyMono-Medium"), styles["label"]),
        Spacer(1, 4),
        _paragraph(
            f'<font name="CloudySerif">{flagged}</font>'
            f'<font name="CloudyMono" size="11" color="{INK_3}"> records</font>',
            styles["score"],
        ),
    ]
    facts = _kv_table(
        [
            ("Malicious", _markup(str(summary.get("malicious", 0)))),
            ("Suspicious", _markup(str(summary.get("suspicious", 0)))),
            ("Incomplete", _markup(str(summary.get("incomplete", 0)))),
            ("Clean", _markup(str(summary.get("clean", 0)))),
            ("Errors", _markup(str(summary.get("error", 0)))),
        ],
        label_width=25 * MM,
        total_width=CONTENT_WIDTH * 0.6,
        styles=styles,
    )
    table = Table([[left, facts]], colWidths=[CONTENT_WIDTH * 0.4, CONTENT_WIDTH * 0.6], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    flow.append(table)
    flow.append(Spacer(1, 18))
    flow.append(_hairline(CONTENT_WIDTH, RULE, 0.8))
    flow.append(Spacer(1, 8))
    flow.append(_paragraph(_mono(f"Scanned     {batch.get('scanned_at', '')}", 7.2), styles["toc"]))
    flow.append(Spacer(1, 14))
    flow.append(
        _paragraph(
            "The complete batch JSON is embedded in this PDF as the attachment "
            + _mono("derisk.json", 7.4)
            + ".",
            styles["small"],
        )
    )
    return flow


def render_derisk_report_pdf(scan: dict[str, Any]) -> bytes:
    """Render a single-model/local scan or a batch scan as a PDF with ``derisk.json`` attached."""
    from pypdf import PdfReader, PdfWriter
    from reportlab.platypus import BaseDocTemplate, Frame, NextPageTemplate, PageBreak, PageTemplate

    _register_fonts()
    is_batch = "scans" in scan and "files" not in scan
    if is_batch:
        target_label = f"{scan.get('count', 0)} models"
        doc_title = "DE-risk batch scan report"
        subject = "DE-risk batch scan of Hugging Face GGUF repositories"
        footer = (
            f"Generated {scan.get('scanned_at', '')}  ·  CloudyAI Model Hub {__version__}  ·  "
            "Verify before compliance use"
        )
    else:
        target_label = str(scan.get("model_id") or scan.get("target") or "scan")
        doc_title = f"DE-risk scan: {target_label}"
        subject = "GGUF, chat template and Ollama Modelfile safety scan"
        footer = (
            f"Generated {scan.get('scanned_at', '')}  ·  CloudyAI Model Hub {__version__}  ·  "
            "Verify before compliance use"
        )

    buffer = io.BytesIO()
    doc = BaseDocTemplate(
        buffer,
        pagesize=(A4_WIDTH, A4_HEIGHT),
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=TOP_MARGIN,
        bottomMargin=BOTTOM_MARGIN,
        title=doc_title,
        author="CloudyAI Model Hub",
        subject=subject,
        creator=f"CloudyAI Model Hub {__version__}",
        keywords="DE-risk, GGUF, chat template, Hugging Face, supply chain security",
    )
    cover_frame = Frame(
        MARGIN_X, BOTTOM_MARGIN, CONTENT_WIDTH, A4_HEIGHT - 14 * MM - BOTTOM_MARGIN, id="cover"
    )
    body_frame = Frame(
        MARGIN_X, BOTTOM_MARGIN, CONTENT_WIDTH, A4_HEIGHT - TOP_MARGIN - BOTTOM_MARGIN, id="body"
    )
    doc.addPageTemplates(
        [
            PageTemplate(id="Cover", frames=[cover_frame], onPage=_decorate_cover),
            PageTemplate(id="Body", frames=[body_frame], onPage=_decorate_body(target_label)),
        ]
    )
    styles = _extended_styles()
    story: list[Any] = _batch_cover(scan, styles) if is_batch else _cover(scan, styles)
    story += [NextPageTemplate("Body"), PageBreak()]
    story += _batch_body(scan, styles) if is_batch else _body(scan, styles)
    doc.build(story, canvasmaker=_numbered_canvas(footer))

    reader = PdfReader(io.BytesIO(buffer.getvalue()))
    writer = PdfWriter(clone_from=reader)
    payload = json.dumps(scan, indent=2, ensure_ascii=False).encode("utf-8")
    writer.add_attachment("derisk.json", payload)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
