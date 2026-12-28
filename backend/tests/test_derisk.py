"""DE-risk scanning: local GGUF/Modelfile, bounded remote scans, diffs, records and clean copies."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from backend import gguf, hf_client
from backend.derisk import (
    DeriskError,
    compare_embedded_with_official,
    diff_two_templates,
    parse_model_list,
    prepare_local_clean_copy,
    prepare_remote_clean_copy,
    scan_huggingface_batch,
    scan_huggingface_model,
    scan_local_file,
)
from backend.derisk_layout import analyze_remote_layout
from backend.derisk_report import render_derisk_report_pdf
from backend.tests.gguf_factory import (
    TensorSpec,
    build_gguf,
    clean_template,
    default_tensors,
    malicious_template,
)

QUANTUM = "acme-labs/quantum-7b-gguf"
BASE = "acme-labs/quantum-7b-base"
MODELFILE_MODEL = "acme-labs/instruct-modelfile"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


def _collect_async(chunks: Any) -> bytes:
    async def collect() -> bytes:
        parts: list[bytes] = []
        async for chunk in chunks:
            parts.append(chunk)
        return b"".join(parts)

    return asyncio.run(collect())


def _malicious_fixture(*, duplicate: bool = True, gap: bool = True) -> Any:
    metadata: list[tuple[str, Any]] = [
        ("general.architecture", "llama"),
        ("general.author", "fixture-author"),
        ("tokenizer.chat_template", malicious_template()),
    ]
    if duplicate:
        metadata.extend(
            [
                ("general.author", "second-author"),
                ("tokenizer.chat_template", "clean duplicate"),
            ]
        )
    tensors = [
        TensorSpec("a.weight", (8,), 0, pad_before=32 if gap else 0, data=bytes(range(32))),
        TensorSpec("b.weight", (4,), 0, data=b"ABCD" * 4),
    ]
    first = build_gguf(metadata=metadata, tensors=tensors)
    pad_len = first.data_start - first.tensor_info_end
    fixture = build_gguf(
        metadata=metadata,
        tensors=tensors,
        header_padding=b"PAD!" * (pad_len // 4) + b"X" * (pad_len % 4),
        trailing=b"MZ\x90\x00hidden trailing payload",
    )
    data = bytearray(fixture.data)
    if gap:
        data[fixture.data_start : fixture.data_start + 32] = b"EVIL" * 8
    return fixture, bytes(data)


def _make_hub_fixture(
    root: Path,
    model_id: str,
    files: dict[str, bytes | str],
    *,
    info_extra: dict[str, Any] | None = None,
) -> Path:
    folder = root / model_id.replace("/", "--")
    folder.mkdir(parents=True)
    tree: list[dict[str, Any]] = []
    for path, content in files.items():
        raw = content.encode("utf-8") if isinstance(content, str) else content
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        tree.append(
            {
                "type": "file",
                "path": path,
                "size": len(raw),
                "lfs": {"oid": hashlib.sha256(raw).hexdigest(), "size": len(raw)},
            }
        )
    info = {
        "id": model_id,
        "author": model_id.split("/")[0],
        "createdAt": "2026-03-04T00:00:00.000Z",
        "lastModified": "2026-03-05T00:00:00.000Z",
        "downloads": 777,
        "likes": 7,
        "tags": ["gguf"],
        **(info_extra or {}),
    }
    (folder / "info.json").write_text(json.dumps(info), encoding="utf-8")
    (folder / "tree.json").write_text(json.dumps(tree), encoding="utf-8")
    return folder


class TestLocalScan:
    def test_clean_local_gguf_is_clean(self, tmp_path: Path) -> None:
        fixture = build_gguf(
            metadata=[
                ("general.architecture", "llama"),
                ("general.author", "author"),
                ("tokenizer.chat_template", clean_template()),
            ],
            tensors=default_tensors(),
        )
        path = tmp_path / "clean.gguf"
        path.write_bytes(fixture.data)
        scan = run(scan_local_file(path))
        assert scan["verdict"] == "CLEAN"
        assert scan["files"][0]["verdict"] == "CLEAN"
        assert scan["files"][0]["layout"]["trailing_data"]["present"] is False
        assert scan["record"]["gguf_author"] == "author"

    def test_local_gguf_reports_template_duplicate_padding_and_tail(self, tmp_path: Path) -> None:
        fixture, data = _malicious_fixture()
        path = tmp_path / "bad.gguf"
        path.write_bytes(data)
        scan = run(scan_local_file(path))
        assert scan["verdict"] == "MALICIOUS"
        file_result = scan["files"][0]
        categories = {finding["category"] for finding in file_result["findings"]}
        assert "conditional_powershell_dropper_execution" in categories
        assert "duplicate_metadata_keys" in categories
        assert "nonzero_alignment_padding" in categories
        assert "nonzero_inter_tensor_padding" in categories
        assert "trailing_data" in categories
        layout = file_result["layout"]
        assert layout["alignment_padding"]["nonzero_bytes"] > 0
        assert layout["inter_tensor_gaps"]["nonzero_bytes"] > 0
        assert layout["trailing_data"]["present"] is True
        assert layout["trailing_data"]["complete"] is True
        assert "windows_pe" in layout["trailing_data"]["signatures"]
        assert file_result["gguf"]["duplicate_keys"]["general.author"] == 2
        record = scan["record"]
        assert record["flagged"] is True
        assert record["gguf_author"] == "fixture-author"
        assert record["malicious_templates"]
        assert record["malicious_templates"][0]["template_key"] == "tokenizer.chat_template"

    def test_local_gguf_error_is_reported_as_error(self, tmp_path: Path) -> None:
        path = tmp_path / "broken.gguf"
        path.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 10)
        scan = run(scan_local_file(path))
        assert scan["verdict"] == "ERROR"
        assert scan["files"][0]["verdict"] == "ERROR"
        assert scan["files"][0]["error"]

    def test_local_modelfile_fixture_is_scanned(self) -> None:
        scan = run(scan_local_file(FIXTURES / "instruct-modelfile" / "Modelfile"))
        assert scan["verdict"] == "MALICIOUS"
        file_result = scan["files"][0]
        assert file_result["format"] == "modelfile"
        assert file_result["modelfile"]["from"] == "./model.gguf"
        assert any("powershell" in finding["category"] for finding in file_result["findings"])
        assert scan["record"]["malicious_templates"]

    def test_local_invalid_paths_are_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            run(scan_local_file(tmp_path / "missing.gguf"))
        other = tmp_path / "notes.txt"
        other.write_text("just some notes", encoding="utf-8")
        with pytest.raises(DeriskError, match="neither"):
            run(scan_local_file(other))

    def test_local_scan_can_compare_with_base_model(self, tmp_path: Path, hub: Any) -> None:
        fixture = build_gguf(
            metadata=[
                ("general.architecture", "llama"),
                ("general.base_model.count", 1),
                ("general.base_model.0.organization", "acme-labs"),
                ("general.base_model.0.name", "quantum-7b-base"),
                ("tokenizer.chat_template", malicious_template()),
            ],
            tensors=default_tensors(),
        )
        path = tmp_path / "local.gguf"
        path.write_bytes(fixture.data)
        scan = run(scan_local_file(path))
        comparison = scan["comparison"]
        assert comparison["status"] == "compared"
        assert comparison["official"]["model_id"] == BASE
        assert comparison["identical"] is False
        assert comparison["comparisons"][0]["diff"]["changed"] is True


class TestLayout:
    def test_remote_layout_samples_long_trailing_regions(self) -> None:
        metadata = [("general.architecture", "llama"), ("general.author", "a")]
        fixture = build_gguf(metadata=metadata, tensors=default_tensors())
        # Pretend a large trailing payload was appended after the weights.
        prefix = fixture.data[: fixture.data_start]
        huge_trailing = b"fore" + b"X" * 200 + b"tail"
        total = fixture.weights_end + 500_000
        tail_start = total - 200
        tail = b"Q" * 200
        info = gguf.parse_gguf_bytes(prefix, file_size=total, allow_partial=True)
        assert info.weights_end == fixture.weights_end
        attribution = analyze_remote_layout(
            info,
            prefix=prefix,
            tail=tail,
            trailing_first=huge_trailing[:4096],
            tail_start=tail_start,
        )
        trailing = attribution["trailing_data"]
        assert trailing["present"] is True
        assert trailing["complete"] is False
        assert trailing["sampled"] is True
        assert trailing["nonzero_bytes"] is None
        assert trailing["length"] == 500_000
        assert any(issue["category"] == "trailing_data" for issue in attribution["issues"])
        assert trailing["preview"]

    def test_clean_padding_is_not_flagged(self, tmp_path: Path) -> None:
        fixture = build_gguf(metadata=[("general.architecture", "llama")], tensors=default_tensors())
        path = tmp_path / "zeros.gguf"
        path.write_bytes(fixture.data)
        scan = run(scan_local_file(path))
        layout = scan["files"][0]["layout"]
        assert layout["alignment_padding"]["nonzero_bytes"] == 0
        assert layout["inter_tensor_gaps"]["nonzero_bytes"] == 0
        assert layout["issues"] == []


class TestDiffs:
    def test_diff_shows_added_removed_and_hidden_characters(self) -> None:
        diff = diff_two_templates("line one\nline two\u200b\n", "line one\nline three\n")
        assert diff["changed"] is True
        assert diff["added_lines"] >= 1
        assert diff["removed_lines"] >= 1
        removed = [line for line in diff["lines"] if line["kind"] == "removed"]
        added = [line for line in diff["lines"] if line["kind"] == "added"]
        assert removed[0]["text"] == "line three"
        assert added[0]["text"] == "line two<U+200B>"
        assert "line two\u200b" in diff["unified"]

    def test_identical_templates_have_no_diff_lines(self) -> None:
        diff = diff_two_templates("abc\n", "abc\n")
        assert diff["equal"] is True
        assert diff["lines"] == []
        assert diff["summary"] == "Identical to the official template"

    def test_trailing_newline_difference_is_visible(self) -> None:
        diff = diff_two_templates("abc", "abc\n")
        assert diff["equal"] is False
        assert diff["newline_only"] is True
        changed = [line for line in diff["lines"] if line["kind"] in {"added", "removed"}]
        assert changed and all("line ending differs" in line["text"] for line in changed)
        assert diff["summary"] == "Same text with different line endings"

    def test_comparison_without_official_template_is_unavailable(self) -> None:
        embedded = [{"key": "tokenizer.chat_template", "name": "default", "text": "{{ messages }}"}]
        comparison = compare_embedded_with_official(embedded, None)
        assert comparison["status"] == "unavailable"
        assert comparison["official_found"] is False
        assert comparison["comparisons"][0]["diff"] is None
        assert "No official chat template" in comparison["note"]


class TestHuggingFaceScan:
    def test_remote_gguf_fixture_is_malicious_with_official_diff_and_record(self, hub: Any) -> None:
        scan = run(scan_huggingface_model(QUANTUM))
        assert scan["verdict"] == "MALICIOUS"
        assert scan["kind"] == "hf"
        file_result = scan["files"][0]
        assert file_result["remote"] is True
        assert file_result["verdict"] == "MALICIOUS"
        assert any(
            finding["category"] == "conditional_powershell_dropper_execution"
            for finding in file_result["findings"]
        )
        comparison = file_result["comparison"]
        assert comparison["status"] == "compared"
        assert comparison["official"]["model_id"] == BASE
        assert comparison["official"]["role"] == "base_model"
        assert comparison["identical"] is False
        assert comparison["official_only"] == [
            {
                "name": "tools",
                "key": "tokenizer.chat_template.tools",
                "source": "tokenizer_config.json",
                "sha256": comparison["official_only"][0]["sha256"],
                "char_count": comparison["official_only"][0]["char_count"],
            }
        ]
        diff = comparison["comparisons"][0]["diff"]
        assert diff["changed"] is True
        assert any("powershell.exe" in line["text"] for line in diff["lines"] if line["kind"] == "added")
        layout = file_result["layout"]
        assert layout["remote"] is True
        assert layout["remote_weights_scanned"] is False
        assert layout["alignment_padding"]["nonzero_bytes"] > 0
        assert layout["inter_tensor_gaps"]["scanned"] is False
        assert layout["trailing_data"]["present"] is True
        assert "windows_pe" in layout["trailing_data"]["signatures"]
        assert any(
            reason["category"] == "remote_weights_not_scanned" for reason in file_result["incomplete_reasons"]
        )
        record = scan["record"]
        assert record["model_id"] == QUANTUM
        assert record["created_at"] == "2026-01-15T09:30:00.000Z"
        assert record["surfaced_at"] == "2026-01-15T09:30:00.000Z"
        assert record["downloads"] == 28400
        assert record["gguf_author"] == "acme-labs"
        assert record["flagged"] is True
        assert record["malicious_templates"][0]["template_key"] == "tokenizer.chat_template"
        assert record["malicious_templates"][0]["text"]
        assert scan["records"] == [record]
        assert scan["risk_score"] > 0

    def test_remote_modelfile_fixture_is_scanned(self, hub: Any) -> None:
        scan = run(scan_huggingface_model(MODELFILE_MODEL))
        assert scan["verdict"] == "MALICIOUS"
        file_result = scan["files"][0]
        assert file_result["format"] == "modelfile"
        assert file_result["remote"] is True
        assert scan["record"]["downloads"] == 9100
        assert scan["record"]["malicious_templates"]
        assert scan["record"]["malicious_templates"][0]["template_key"] == "Modelfile:SYSTEM"

    def test_remote_clean_gguf_is_incomplete_not_clean(self, tmp_path: Path, install_hub: Any) -> None:
        fixture = build_gguf(
            metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", clean_template())],
            tensors=default_tensors(),
        )
        _make_hub_fixture(
            tmp_path,
            "clean-org/clean-gguf",
            {"model.gguf": fixture.data},
            info_extra={"author": "clean-org"},
        )
        install_hub(fixtures_dir=tmp_path)
        scan = run(scan_huggingface_model("clean-org/clean-gguf"))
        assert scan["verdict"] == "INCOMPLETE"
        file_result = scan["files"][0]
        assert file_result["verdict"] == "INCOMPLETE"
        assert file_result["findings"] == []
        assert any(
            reason["category"] == "remote_weights_not_scanned" for reason in file_result["incomplete_reasons"]
        )
        assert scan["records"] == []

    def test_remote_repository_template_is_used_when_no_base_model(
        self, tmp_path: Path, install_hub: Any
    ) -> None:
        fixture = build_gguf(
            metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", clean_template())],
            tensors=default_tensors(),
        )
        _make_hub_fixture(
            tmp_path,
            "solo-org/solo-gguf",
            {
                "model.gguf": fixture.data,
                "tokenizer_config.json": json.dumps({"chat_template": clean_template()}),
            },
        )
        install_hub(fixtures_dir=tmp_path)
        scan = run(scan_huggingface_model("solo-org/solo-gguf"))
        comparison = scan["files"][0]["comparison"]
        assert comparison["status"] == "compared"
        assert comparison["official"]["role"] == "model"
        assert comparison["identical"] is True
        assert comparison["comparisons"][0]["diff"]["equal"] is True

    def test_remote_header_budget_falls_back_to_hub_gguf_template(
        self, tmp_path: Path, install_hub: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixture = build_gguf(
            metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", clean_template())],
            tensors=default_tensors(),
        )
        _make_hub_fixture(
            tmp_path,
            "big-org/big-gguf",
            {"model.gguf": fixture.data},
            info_extra={"gguf": {"chat_template": malicious_template(), "architecture": "llama"}},
        )
        install_hub(fixtures_dir=tmp_path)
        monkeypatch.setattr("backend.derisk.REMOTE_SCAN_HEADER_LIMIT", 64)
        scan = run(scan_huggingface_model("big-org/big-gguf"))
        assert scan["verdict"] == "MALICIOUS"
        file_result = scan["files"][0]
        assert file_result["layout"]["header_scanned"] is False
        assert file_result["templates"][0]["verdict"] == "MALICIOUS"
        assert any(
            reason["category"] == "remote_header_budget_exceeded"
            for reason in file_result["incomplete_reasons"]
        )
        assert scan["record"]["malicious_templates"]
        assert any("bounded remote metadata read budget" in note for note in scan["notes"])

    def test_remote_header_budget_fallback_with_clean_template_is_incomplete(
        self, tmp_path: Path, install_hub: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixture = build_gguf(
            metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", clean_template())],
            tensors=default_tensors(),
        )
        _make_hub_fixture(
            tmp_path,
            "big-org/clean-big-gguf",
            {"model.gguf": fixture.data},
            info_extra={"gguf": {"chat_template": clean_template(), "architecture": "llama"}},
        )
        install_hub(fixtures_dir=tmp_path)
        monkeypatch.setattr("backend.derisk.REMOTE_SCAN_HEADER_LIMIT", 64)
        scan = run(scan_huggingface_model("big-org/clean-big-gguf"))
        assert scan["verdict"] == "INCOMPLETE"
        file_result = scan["files"][0]
        assert file_result["verdict"] == "INCOMPLETE"
        assert file_result["templates"][0]["verdict"] == "CLEAN"
        assert scan["records"] == []

    def test_remote_model_without_gguf_or_modelfile_is_scanned_for_repo_artifacts(self, hub: Any) -> None:
        scan = run(scan_huggingface_model("acme-labs/nimbus-7b-instruct"))
        assert scan["kind"] == "hf"
        assert scan["files"]
        assert any(item["format"] == "metadata" for item in scan["files"])
        assert scan["verdict"] in {"CLEAN", "INCOMPLETE", "SUSPICIOUS"}

    def test_model_list_parsing_and_batch(self, hub: Any) -> None:
        assert parse_model_list("a/b, c/d\n a/b; e/f") == ["a/b", "c/d", "e/f"]
        batch = run(scan_huggingface_batch(f"{QUANTUM}, {MODELFILE_MODEL}\nnobody/none"))
        assert batch["requested"] == 3
        assert batch["summary"]["malicious"] == 2
        assert batch["summary"]["error"] == 1
        assert len(batch["records"]) == 2
        assert all(record["model_id"] for record in batch["records"])
        error_scan = next(scan for scan in batch["scans"] if scan["verdict"] == "ERROR")
        assert error_scan["error"]
        with pytest.raises(DeriskError):
            run(scan_huggingface_batch(""))
        with pytest.raises(DeriskError, match="at most"):
            run(scan_huggingface_batch(",".join(f"org/model-{index}" for index in range(26))))


class TestCleanCopy:
    def test_local_clean_copy_strips_templates_dedupes_and_preserves_weights(self, tmp_path: Path) -> None:
        fixture, data = _malicious_fixture()
        path = tmp_path / "bad.gguf"
        path.write_bytes(data)
        original = gguf.parse_gguf_path(path)
        download = run(prepare_local_clean_copy(path, action="strip"))
        result = b"".join(download.chunks)
        assert len(result) == download.size
        rebuilt = gguf.parse_gguf_bytes(result)
        assert rebuilt.complete is True
        assert rebuilt.duplicate_keys == {}
        assert not any(key.startswith("tokenizer.chat_template") for key in rebuilt.metadata)
        assert rebuilt.metadata["general.author"] == "fixture-author"
        assert len(result) == rebuilt.weights_end
        assert result[rebuilt.tensor_info_end : rebuilt.data_start] == b"\x00" * (
            rebuilt.data_start - rebuilt.tensor_info_end
        )
        for name in ("a.weight", "b.weight"):
            old = next(tensor for tensor in original.tensors if tensor.name == name)
            new = next(tensor for tensor in rebuilt.tensors if tensor.name == name)
            assert old.rel_offset == new.rel_offset
            assert (
                result[
                    rebuilt.data_start + new.rel_offset : rebuilt.data_start + new.rel_offset + new.byte_size
                ]
                == data[
                    original.data_start + old.rel_offset : original.data_start
                    + old.rel_offset
                    + old.byte_size
                ]
            )
        gap_start = rebuilt.data_start
        assert result[gap_start : gap_start + 32] == b"\x00" * 32

    def test_local_clean_copy_replaces_with_provided_or_official_template(
        self, tmp_path: Path, hub: Any
    ) -> None:
        fixture, data = _malicious_fixture(duplicate=False, gap=False)
        path = tmp_path / "bad.gguf"
        path.write_bytes(data)
        provided = run(prepare_local_clean_copy(path, action="replace", template_text="{{ 'trusted' }}"))
        rebuilt = gguf.parse_gguf_bytes(b"".join(provided.chunks))
        assert rebuilt.metadata["tokenizer.chat_template"] == "{{ 'trusted' }}"
        official = run(prepare_local_clean_copy(path, action="replace", base_model=BASE))
        rebuilt_official = gguf.parse_gguf_bytes(b"".join(official.chunks))
        assert rebuilt_official.metadata["tokenizer.chat_template"] == clean_template()
        assert "tokenizer.chat_template.tools" in rebuilt_official.metadata
        assert official.summary["trusted_template_source"].startswith("official template")

    def test_local_clean_copy_options_errors(self, tmp_path: Path) -> None:
        fixture, data = _malicious_fixture(duplicate=False, gap=False)
        path = tmp_path / "bad.gguf"
        path.write_bytes(data)
        with pytest.raises(DeriskError, match="template_action"):
            run(prepare_local_clean_copy(path, action="invalid"))
        with pytest.raises(DeriskError, match="trusted template"):
            run(prepare_local_clean_copy(path, action="replace"))
        truncated = tmp_path / "truncated.gguf"
        truncated.write_bytes(fixture.data[: fixture.weights_end - 4])
        with pytest.raises(DeriskError, match="ends before"):
            run(prepare_local_clean_copy(truncated))

    def test_remote_clean_copy_streams_weights_and_drops_trailing_data(
        self, hub: Any, tmp_path: Path
    ) -> None:
        original_data = (FIXTURES / "quantum-7b-gguf" / "model.gguf").read_bytes()
        original_path = tmp_path / "original.gguf"
        original_path.write_bytes(original_data)
        original = gguf.parse_gguf_path(original_path)
        download = run(prepare_remote_clean_copy(QUANTUM, "model.gguf", action="replace"))
        result = _collect_async(download.chunks)
        assert len(result) == download.size
        assert download.filename == "model-clean.gguf"
        rebuilt = gguf.parse_gguf_bytes(result)
        assert rebuilt.complete is True
        assert rebuilt.metadata["tokenizer.chat_template"] == clean_template()
        assert rebuilt.metadata["tokenizer.chat_template.tools"]
        assert len(result) == rebuilt.weights_end
        assert download.summary["dropped_trailing_bytes"] > 0
        assert result[rebuilt.tensor_info_end : rebuilt.data_start] == b"\x00" * (
            rebuilt.data_start - rebuilt.tensor_info_end
        )
        for old in original.tensors:
            new = next(tensor for tensor in rebuilt.tensors if tensor.name == old.name)
            assert old.rel_offset == new.rel_offset
            assert (
                result[
                    rebuilt.data_start + new.rel_offset : rebuilt.data_start + new.rel_offset + new.byte_size
                ]
                == original_data[
                    original.data_start + old.rel_offset : original.data_start
                    + old.rel_offset
                    + old.byte_size
                ]
            )
        kept = run(prepare_remote_clean_copy(QUANTUM, "model.gguf", action="keep"))
        kept_result = _collect_async(kept.chunks)
        kept_rebuilt = gguf.parse_gguf_bytes(kept_result)
        assert kept_rebuilt.metadata["tokenizer.chat_template"] == malicious_template()
        assert len(kept_result) == kept_rebuilt.weights_end
        assert len(kept_result) < len(original_data)
        assert kept_result[kept_rebuilt.tensor_info_end : kept_rebuilt.data_start] == b"\x00" * (
            kept_rebuilt.data_start - kept_rebuilt.tensor_info_end
        )
        stripped = run(prepare_remote_clean_copy(QUANTUM, "model.gguf", action="strip"))
        stripped_rebuilt = gguf.parse_gguf_bytes(_collect_async(stripped.chunks))
        assert not any(key.startswith("tokenizer.chat_template") for key in stripped_rebuilt.metadata)

    def test_remote_clean_copy_requires_a_gguf_path(self, hub: Any) -> None:
        with pytest.raises(DeriskError, match=".gguf"):
            run(prepare_remote_clean_copy(QUANTUM, "README.md"))


class TestRangesAndTemplates:
    def test_fetch_range_and_tokenizer_templates(self, hub: Any) -> None:
        result = run(hf_client.fetch_range(BASE, "tokenizer_config.json", 0, 15))
        assert result is not None
        assert result.status == 206
        assert result.total and result.total > 16
        assert len(result.data) == 16
        templates = run(hf_client.fetch_tokenizer_templates(BASE))
        assert templates["found"] is True
        assert [item["name"] for item in templates["templates"]] == ["default", "tools"]
        assert templates["files"] == ["tokenizer_config.json"]
        missing = run(hf_client.fetch_range(BASE, "does-not-exist", 0, 10))
        assert missing is None

    def test_pdf_renders_from_a_scan(self, hub: Any) -> None:
        scan = run(scan_huggingface_model(QUANTUM))
        pdf = render_derisk_report_pdf(scan)
        assert pdf.startswith(b"%PDF-")
