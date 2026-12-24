"""GGUF container parsing, layout accounting, padding analysis helpers and clean-copy rebuilds."""

from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest

from backend import gguf
from backend.tests.gguf_factory import TensorSpec, build_gguf, default_tensors


def _write(tmp_path: Path, fixture: bytes, name: str = "model.gguf") -> Path:
    path = tmp_path / name
    path.write_bytes(fixture)
    return path


def test_parse_reads_header_metadata_templates_and_tensors(tmp_path: Path) -> None:
    fixture = build_gguf(
        metadata=[
            ("general.architecture", "llama"),
            ("general.name", "Synthetic"),
            ("general.author", "acme"),
            ("tokenizer.chat_template", "{{ messages }}"),
            ("tokenizer.chat_template.tools", "{{ tools }}"),
            ("tokenizer.ggml.model", "llama"),
        ],
        tensors=default_tensors(),
    )
    path = _write(tmp_path, fixture.data)
    info = gguf.parse_gguf_path(path)
    assert info.version == 3
    assert info.alignment == 32
    assert info.tensor_count == 2
    assert info.metadata_count == 7
    assert info.metadata_end == fixture.metadata_end
    assert info.tensor_info_end == fixture.tensor_info_end
    assert info.data_start == fixture.data_start
    assert info.weights_end == fixture.weights_end
    assert info.file_size == len(fixture.data)
    assert info.complete is True
    assert info.unknown_quant_types == []
    assert [t.name for t in info.tensors] == ["token_embd.weight", "output_norm.weight"]
    assert info.tensors[0].byte_size == 32
    assert info.tensors[1].byte_size == 16
    assert info.tensors[0].rel_offset == 0
    assert info.tensors[1].rel_offset == 32
    assert info.metadata["general.architecture"] == "llama"
    assert info.metadata_value("general.author") == "acme"
    assert [(t.key, t.name, t.text) for t in info.templates] == [
        ("tokenizer.chat_template", "default", "{{ messages }}"),
        ("tokenizer.chat_template.tools", "tools", "{{ tools }}"),
    ]


def test_metadata_arrays_and_scalars_are_parsed(tmp_path: Path) -> None:
    fixture = build_gguf(
        metadata=[
            ("general.tags", ["llama", "chat"]),
            ("general.quantization_version", 2),
            ("general.some_flag", True),
            ("tokenizer.ggml.tokens", ["<unk>", "<s>"]),
            ("general.extra.large", list(range(300))),
        ],
        tensors=[],
    )
    info = gguf.parse_gguf_bytes(fixture.data)
    assert info.metadata["general.tags"] == ["llama", "chat"]
    assert info.metadata["general.quantization_version"] == 2
    assert info.metadata["general.some_flag"] is True
    # Large arrays are skipped for memory; template scanning does not need vocabularies.
    assert info.metadata["tokenizer.ggml.tokens"] is None
    assert info.tensors == []
    assert info.complete is True


def test_duplicate_metadata_keys_are_reported_and_first_value_kept(tmp_path: Path) -> None:
    fixture = build_gguf(
        metadata=[
            ("tokenizer.chat_template", "first"),
            ("tokenizer.chat_template", "second"),
            ("general.author", "a"),
            ("general.author", "b"),
        ],
        tensors=default_tensors(),
    )
    info = gguf.parse_gguf_bytes(fixture.data)
    assert info.duplicate_keys == {
        "tokenizer.chat_template": [0, 1],
        "general.author": [2, 3],
    }
    assert info.metadata_value("general.author") == "a"
    assert [t.text for t in info.templates] == ["first", "second"]
    assert gguf.clean_copy_metadata_keys(info, set())[0].key == "tokenizer.chat_template"


def test_alignment_and_version_errors(tmp_path: Path) -> None:
    v2 = build_gguf(metadata=[("general.architecture", "llama")], tensors=[], version=2)
    assert gguf.parse_gguf_bytes(v2.data).version == 2
    v1 = build_gguf(metadata=[], tensors=[], version=1)
    with pytest.raises(gguf.GGUFError, match="version"):
        gguf.parse_gguf_bytes(v1.data)
    with pytest.raises(gguf.GGUFError, match="magic"):
        gguf.parse_gguf_bytes(b"GGML" + b"\x00" * 32)


def test_invalid_alignment_falls_back_with_a_note() -> None:
    fixture = build_gguf(
        metadata=[("general.alignment", 24)],
        tensors=[],
        alignment=32,
        include_alignment_key=False,
    )
    info = gguf.parse_gguf_bytes(fixture.data)
    assert info.alignment == 32
    assert any("alignment" in note.lower() for note in info.parse_notes)


def test_truncated_header_reports_needed_bytes_for_range_fetches() -> None:
    fixture = build_gguf(
        metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", "x" * 500)],
        tensors=default_tensors(),
    )
    cut = fixture.tensor_info_end - 20
    with pytest.raises(gguf.GGUFTruncatedError) as raised:
        gguf.parse_gguf_bytes(fixture.data[:cut], allow_partial=True)
    assert raised.value.needed > cut
    full_prefix = fixture.data[: fixture.tensor_info_end]
    info = gguf.parse_gguf_bytes(
        full_prefix,
        file_size=len(fixture.data),
        allow_partial=True,
    )
    assert info.tensor_info_end == fixture.tensor_info_end
    assert info.complete is True


def test_truncated_tensor_data_is_marked_incomplete(tmp_path: Path) -> None:
    fixture = build_gguf(metadata=[], tensors=default_tensors())
    truncated = fixture.data[: fixture.weights_end - 4]
    path = _write(tmp_path, truncated)
    info = gguf.parse_gguf_path(path)
    assert info.complete is False
    with pytest.raises(gguf.GGUFError, match="ends before"):
        gguf.parse_gguf_bytes(truncated)
    with pytest.raises(gguf.GGUFError, match="ends before"):
        gguf.clean_copy_plan(info)


def test_unknown_quant_type_marks_incomplete(tmp_path: Path) -> None:
    fixture = build_gguf(tensors=[TensorSpec("mystery.weight", (4,), ggml_type=222, data=b"1234")])
    info = gguf.parse_gguf_path(_write(tmp_path, fixture.data))
    assert info.complete is False
    assert info.unknown_quant_types == [222]
    assert info.tensors[0].byte_size is None
    assert any("quantization" in note for note in info.parse_notes)
    with pytest.raises(gguf.GGUFError, match="unknown quantization"):
        gguf.clean_copy_plan(info)


def test_clean_copy_drops_removed_keys_duplicates_padding_and_tail(tmp_path: Path) -> None:
    tensors = [
        TensorSpec("a.weight", (8,), 0, pad_before=32, data=bytes(range(32))),
        TensorSpec("b.weight", (4,), 0, pad_before=32, data=b"ABCD" * 4),
    ]
    fixture = build_gguf(
        metadata=[
            ("general.architecture", "llama"),
            ("tokenizer.chat_template", "bad"),
            ("tokenizer.chat_template", "duplicate"),
            ("general.author", "acme"),
            ("general.author", "duplicate-author"),
        ],
        tensors=tensors,
        trailing=b"hidden trailing payload",
    )
    path = _write(tmp_path, fixture.data)
    info = gguf.parse_gguf_path(path)
    result = gguf.build_clean_copy_bytes(
        path,
        info,
        remove_keys={"tokenizer.chat_template"},
        add_entries=[("tokenizer.chat_template", "trusted")],
    )
    rebuilt = gguf.parse_gguf_bytes(result)
    assert rebuilt.complete is True
    assert rebuilt.metadata["tokenizer.chat_template"] == "trusted"
    assert rebuilt.metadata["general.author"] == "acme"
    assert rebuilt.duplicate_keys == {}
    assert rebuilt.tensor_count == 2
    assert rebuilt.tensor_info_end < rebuilt.data_start
    assert result[rebuilt.tensor_info_end : rebuilt.data_start] == b"\x00" * (
        rebuilt.data_start - rebuilt.tensor_info_end
    )
    assert len(result) == rebuilt.weights_end
    assert len(result) == gguf.clean_copy_size(
        info,
        {"tokenizer.chat_template"},
        [("tokenizer.chat_template", "trusted")],
    )
    summary = gguf.clean_copy_summary(
        info,
        {"tokenizer.chat_template"},
        [("tokenizer.chat_template", "trusted")],
    )
    assert summary["dropped_trailing_bytes"] == len(b"hidden trailing payload")
    assert summary["removed_metadata_keys"] == ["tokenizer.chat_template"]
    assert summary["dropped_duplicate_keys"] == ["general.author"]
    assert summary["weights_unchanged"] is True
    # Tensor bytes and relative offsets are preserved, and gaps between tensors are zeroed.
    for name, expected in (("a.weight", bytes(range(32))), ("b.weight", b"ABCD" * 4)):
        entry = next(t for t in rebuilt.tensors if t.name == name)
        original = next(t for t in info.tensors if t.name == name)
        assert entry.rel_offset == original.rel_offset
        start = rebuilt.data_start + entry.rel_offset
        assert result[start : start + entry.byte_size] == expected
    assert rebuilt.tensors[1].rel_offset == 96
    assert result[rebuilt.data_start + 64 : rebuilt.data_start + 96] == b"\x00" * 32


def test_clean_copy_header_rewrite_when_using_prefix_builder(tmp_path: Path) -> None:
    fixture = build_gguf(
        metadata=[("general.architecture", "llama"), ("tokenizer.chat_template", "bad")],
        tensors=default_tensors(),
        trailing=b"tail",
    )
    path = _write(tmp_path, fixture.data)
    info = gguf.parse_gguf_path(path)
    remove = {"tokenizer.chat_template"}
    plan = gguf.clean_copy_plan(info, remove)
    raw = fixture.data
    prefix = gguf.build_clean_copy_prefix(lambda off, n: raw[off : off + n], info, plan)
    assert len(prefix) == plan.new_data_start
    data = raw[info.data_start : info.weights_end]
    copied = prefix + b"".join(gguf.iter_cleaned_data_chunks([data], info))
    assert copied == gguf.build_clean_copy_bytes(path, info, remove)


def test_clean_copy_rejects_overlapping_or_misaligned_tensors(tmp_path: Path) -> None:
    overlapping = build_gguf(
        tensors=[
            TensorSpec("a", (8,), 0, data=b"a" * 32),
            TensorSpec("b", (4,), 0, data=b"b" * 16, offset=0),
        ]
    )
    info = gguf.parse_gguf_path(_write(tmp_path, overlapping.data, "overlap.gguf"))
    with pytest.raises(gguf.GGUFError, match="overlap"):
        gguf.clean_copy_plan(info)

    misaligned = build_gguf(
        tensors=[TensorSpec("a", (4,), 0, data=b"a" * 16, offset=8)],
        alignment=32,
    )
    info = gguf.parse_gguf_path(_write(tmp_path, misaligned.data, "misaligned.gguf"))
    with pytest.raises(gguf.GGUFError, match="aligned"):
        gguf.clean_copy_plan(info)


def test_quantized_tensor_sizes() -> None:
    assert gguf.tensor_byte_size((32,), 8) == (32, 34)
    assert gguf.tensor_byte_size((256,), 12) == (256, 144)
    assert gguf.tensor_byte_size((7, 3), 0) == (21, 84)
    assert gguf.tensor_byte_size((4,), 222) == (4, None)


def test_header_truncation_limit_is_exposed() -> None:
    data = io.BytesIO(b"GGU")
    with pytest.raises(gguf.GGUFTruncatedError):
        gguf.parse_gguf_stream(data, 3)
    assert struct.pack("<I", 3)[:2] == b"\x03\x00"
