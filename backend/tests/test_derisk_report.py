"""DE-risk PDF report: sections, attachment, fonts, batch report and visible diffs."""

from __future__ import annotations

import asyncio
import copy
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest
from pypdf import PdfReader

from backend import __version__
from backend.derisk import scan_huggingface_batch, scan_huggingface_model, scan_local_file
from backend.derisk_report import derisk_report_filename, render_derisk_report_pdf
from backend.tests.gguf_factory import build_gguf, default_tensors

QUANTUM = "acme-labs/quantum-7b-gguf"
MODELFILE_MODEL = "acme-labs/instruct-modelfile"


def _text(pdf: bytes) -> str:
    reader = PdfReader(io.BytesIO(pdf))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text)


@pytest.fixture
def quantum_scan(hub: Any) -> dict[str, Any]:
    return asyncio.run(scan_huggingface_model(QUANTUM))


@pytest.fixture
def quantum_pdf(quantum_scan: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    return quantum_scan, render_derisk_report_pdf(quantum_scan)


class TestSingleReport:
    def test_is_a_pdf_with_sections_and_footer(self, quantum_pdf: tuple[dict[str, Any], bytes]) -> None:
        _, pdf = quantum_pdf
        reader = PdfReader(io.BytesIO(pdf))
        assert pdf.startswith(b"%PDF-")
        assert 3 <= len(reader.pages) <= 10
        text = _normalise(_text(pdf))
        for heading in (
            "DE-RISK SCAN",
            "Scan summary",
            "Files, artifacts and layout",
            "Chat templates",
            "Official template comparison",
            "Findings",
            "Trailing data and padding",
            "Findings record",
            "Clean copy and verification",
        ):
            assert heading in text
        assert QUANTUM in text
        assert "Malicious" in text
        assert "acme-labs/quantum-7b-base" in text
        assert "28,400" in text
        assert f"CloudyAI Model Hub {__version__}" in text
        assert "Verify before compliance use" in text
        assert re.search(r"Page 1 of \d", text)

    def test_diff_lines_are_visible_and_named_official_templates_are_reported(
        self, quantum_pdf: tuple[dict[str, Any], bytes]
    ) -> None:
        _, pdf = quantum_pdf
        text = _normalise(_text(pdf))
        assert "powershell.exe" in text
        assert "line added" in text
        assert "tools" in text
        assert "1 line added" in text

    def test_attachment_matches_the_scan(self, quantum_pdf: tuple[dict[str, Any], bytes]) -> None:
        scan, pdf = quantum_pdf
        attachments = PdfReader(io.BytesIO(pdf)).attachments
        assert "derisk.json" in attachments
        assert json.loads(attachments["derisk.json"][0]) == scan

    def test_only_cloudy_fonts_are_embedded(self, quantum_pdf: tuple[dict[str, Any], bytes]) -> None:
        _, pdf = quantum_pdf
        names: set[str] = set()
        for page in PdfReader(io.BytesIO(pdf)).pages:
            fonts = page.get("/Resources", {}).get("/Font", {})
            for ref in fonts.values():
                base = ref.get_object().get("/BaseFont")
                if base:
                    names.add(str(base))
        embedded = {name for name in names if "Cloudy" in name}
        assert embedded
        assert not any("Plex" in name for name in names)

    def test_rendering_does_not_modify_the_scan(self, quantum_scan: dict[str, Any]) -> None:
        snapshot = copy.deepcopy(quantum_scan)
        render_derisk_report_pdf(quantum_scan)
        assert quantum_scan == snapshot


class TestBatchAndLocalReports:
    def test_batch_report_renders_and_embeds_json(self, hub: Any) -> None:
        batch = asyncio.run(scan_huggingface_batch(f"{QUANTUM}, {MODELFILE_MODEL}, nobody/none"))
        pdf = render_derisk_report_pdf(batch)
        reader = PdfReader(io.BytesIO(pdf))
        text = _normalise(_text(pdf))
        assert "Batch model scan" in text
        assert "Batch summary" in text
        assert QUANTUM in text
        assert "Findings record" in text
        assert "Malicious model id" in text.upper() or "MALICIOUS MODEL ID" in text
        assert json.loads(reader.attachments["derisk.json"][0]) == batch

    def test_local_report_with_hostile_template_text_is_escaped(self, tmp_path: Path) -> None:
        hostile = (
            "{{ '<b>bold</b> & <img src=x onerror=alert(1)>' }}"
            "{{ 'powershell.exe -nop -w hidden -enc SQBFAFgA' }}"
        )
        fixture = build_gguf(
            metadata=[
                ("general.architecture", "llama"),
                ("general.author", "report-author"),
                ("tokenizer.chat_template", hostile),
            ],
            tensors=default_tensors(),
        )
        path = tmp_path / "hostile.gguf"
        path.write_bytes(fixture.data)
        scan = asyncio.run(scan_local_file(path))
        pdf = render_derisk_report_pdf(scan)
        text = _normalise(_text(pdf))
        assert "hostile.gguf" in text
        assert "report-author" in text
        assert "<img src=x onerror=alert(1)>" in text

    def test_minimal_error_scan_still_renders(self, tmp_path: Path) -> None:
        path = tmp_path / "broken.gguf"
        path.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 4)
        scan = asyncio.run(scan_local_file(path))
        assert scan["verdict"] == "ERROR"
        pdf = render_derisk_report_pdf(scan)
        assert pdf.startswith(b"%PDF-")
        assert "broken.gguf" in _normalise(_text(pdf))


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("Qwen/Qwen2.5-7B-Instruct", "Qwen-Qwen2.5-7B-Instruct-derisk.pdf"),
        ("acme-labs/quantum-7b-gguf", "acme-labs-quantum-7b-gguf-derisk.pdf"),
        ("../../etc/passwd", "etc-passwd-derisk.pdf"),
        ("org/na\u00efve model", "org-na-ve-model-derisk.pdf"),
        ("", "scan-derisk.pdf"),
    ],
)
def test_report_filenames_are_ascii_and_safe(target: str, expected: str) -> None:
    assert derisk_report_filename(target) == expected


def test_report_filename_is_capped() -> None:
    name = derisk_report_filename("org/" + "a" * 500)
    assert len(name) <= 120 + len("-derisk.pdf")
    assert name.endswith("-derisk.pdf")
