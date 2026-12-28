"""GGUF container parsing, layout accounting and clean-copy generation.

Only the container structure is inspected here: the header, metadata entries and tensor
directory. Tensor payloads are located from the tensor directory and their expected byte
sizes, so a scan can find appended data or malformed padding without reading the weights.

The clean-copy generator rebuilds a GGUF from its parts: it rewrites the header with the
kept metadata entries, copies the tensor directory, zeroes alignment padding, copies every
tensor's bytes and drops anything stored after the last tensor.
"""

from __future__ import annotations

import math
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

GGUF_MAGIC = b"GGUF"
GGUF_DEFAULT_ALIGNMENT = 32
GGUF_MAX_DIMS = 4
MAX_STRING_BYTES = 64 * 1024 * 1024
MAX_ARRAY_ELEMENTS = 8 * 1024 * 1024
MAX_ARRAY_DEPTH = 4

#: Value type ids from the GGUF specification.
VALUE_TYPE_NAMES = {
    0: "UINT8",
    1: "INT8",
    2: "UINT16",
    3: "INT16",
    4: "UINT32",
    5: "INT32",
    6: "FLOAT32",
    7: "BOOL",
    8: "STRING",
    9: "ARRAY",
    10: "UINT64",
    11: "INT64",
    12: "FLOAT64",
}

#: (struct format, byte size) for scalar value types.
SCALAR_FORMATS: dict[int, tuple[str, int]] = {
    0: ("<B", 1),
    1: ("<b", 1),
    2: ("<H", 2),
    3: ("<h", 2),
    4: ("<I", 4),
    5: ("<i", 4),
    6: ("<f", 4),
    7: ("<B", 1),
    10: ("<Q", 8),
    11: ("<q", 8),
    12: ("<d", 8),
}

#: ggml tensor type -> (elements per block, bytes per block), from llama.cpp's gguf-py.
GGML_BLOCK_INFO: dict[int, tuple[int, int]] = {
    0: (1, 4),  # F32
    1: (1, 2),  # F16
    2: (32, 18),  # Q4_0
    3: (32, 20),  # Q4_1
    6: (32, 22),  # Q5_0
    7: (32, 24),  # Q5_1
    8: (32, 34),  # Q8_0
    9: (32, 36),  # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110),  # Q3_K
    12: (256, 144),  # Q4_K
    13: (256, 176),  # Q5_K
    14: (256, 210),  # Q6_K
    15: (256, 292),  # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),  # IQ4_NL
    21: (256, 110),  # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136),  # IQ4_XS
    24: (1, 1),  # I8
    25: (1, 2),  # I16
    26: (1, 4),  # I32
    27: (1, 8),  # I64
    28: (1, 8),  # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),  # BF16
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
    39: (32, 17),  # MXFP4
    40: (64, 36),  # NVFP4
    41: (128, 18),  # Q1_0
    42: (64, 18),  # Q2_0
    43: (1, 1),  # F8_E4M3
    143: (128, 28),  # PTQ1_0
}

GGML_TYPE_NAMES = {
    0: "F32",
    1: "F16",
    2: "Q4_0",
    3: "Q4_1",
    6: "Q5_0",
    7: "Q5_1",
    8: "Q8_0",
    9: "Q8_1",
    10: "Q2_K",
    11: "Q3_K",
    12: "Q4_K",
    13: "Q5_K",
    14: "Q6_K",
    15: "Q8_K",
    16: "IQ2_XXS",
    17: "IQ2_XS",
    18: "IQ3_XXS",
    19: "IQ1_S",
    20: "IQ4_NL",
    21: "IQ3_S",
    22: "IQ2_S",
    23: "IQ4_XS",
    24: "I8",
    25: "I16",
    26: "I32",
    27: "I64",
    28: "F64",
    29: "IQ1_M",
    30: "BF16",
    34: "TQ1_0",
    35: "TQ2_0",
    39: "MXFP4",
    40: "NVFP4",
    41: "Q1_0",
    42: "Q2_0",
    43: "F8_E4M3",
    143: "PTQ1_0",
}


class GGUFError(ValueError):
    """The container is not a valid GGUF file or uses an unsupported encoding."""


class GGUFTruncatedError(EOFError):
    """The available bytes end before the header or tensor directory is complete."""

    def __init__(self, needed: int, message: str = "GGUF header is truncated") -> None:
        super().__init__(message)
        self.needed = needed


@dataclass
class KVEntry:
    key: str
    value_type: int
    start: int
    end: int
    value: Any = None


@dataclass
class TensorEntry:
    name: str
    dims: tuple[int, ...]
    ggml_type: int
    rel_offset: int
    byte_size: int | None
    n_elements: int

    @property
    def type_name(self) -> str:
        return GGML_TYPE_NAMES.get(self.ggml_type, f"UNKNOWN_{self.ggml_type}")

    @property
    def end_offset(self) -> int | None:
        return None if self.byte_size is None else self.rel_offset + self.byte_size


@dataclass
class TemplateEntry:
    key: str
    name: str
    text: str


@dataclass
class GGUFInfo:
    version: int
    tensor_count: int
    metadata_count: int
    alignment: int
    header_end: int
    metadata_end: int
    tensor_info_end: int
    data_start: int
    weights_end: int
    file_size: int
    kv_entries: list[KVEntry] = field(default_factory=list)
    tensors: list[TensorEntry] = field(default_factory=list)
    templates: list[TemplateEntry] = field(default_factory=list)
    duplicate_keys: dict[str, list[int]] = field(default_factory=dict)
    unknown_quant_types: list[int] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    complete: bool = True
    parse_notes: list[str] = field(default_factory=list)

    @property
    def padding_start(self) -> int:
        return self.tensor_info_end

    @property
    def padding_end(self) -> int:
        return self.data_start

    def metadata_value(self, key: str) -> Any:
        for entry in self.kv_entries:
            if entry.key == key:
                return entry.value
        return None


def align_offset(offset: int, alignment: int) -> int:
    if alignment <= 1:
        return offset
    remainder = offset % alignment
    return offset if remainder == 0 else offset + alignment - remainder


def tensor_byte_size(dims: tuple[int, ...], ggml_type: int) -> tuple[int, int | None]:
    """Return ``(element_count, byte_size)``; byte size is ``None`` for unknown quant types."""
    elements = 1
    for dim in dims:
        elements *= max(0, int(dim))
    block = GGML_BLOCK_INFO.get(ggml_type)
    if block is None:
        return elements, None
    block_elements, block_bytes = block
    return elements, math.ceil(elements / block_elements) * block_bytes


class _Reader:
    """Small bounded reader over either a file or an in-memory prefix."""

    def __init__(self, stream: BinaryIO, limit: int | None = None) -> None:
        self.stream = stream
        self.limit = limit

    def tell(self) -> int:
        return self.stream.tell()

    def seek(self, offset: int) -> None:
        if offset < 0:
            raise GGUFError("Negative GGUF offset")
        if self.limit is not None and offset > self.limit:
            raise GGUFTruncatedError(offset)
        self.stream.seek(offset)

    def skip(self, count: int) -> None:
        if count < 0:
            raise GGUFError("Negative GGUF skip length")
        target = self.tell() + count
        if self.limit is not None and target > self.limit:
            raise GGUFTruncatedError(target)
        self.stream.seek(target)

    def read_exact(self, count: int) -> bytes:
        if count < 0:
            raise GGUFError("Negative GGUF read length")
        start = self.tell()
        if self.limit is not None and start + count > self.limit:
            raise GGUFTruncatedError(start + count)
        data = self.stream.read(count)
        if len(data) != count:
            raise GGUFTruncatedError(start + count)
        return data

    def unpack(self, fmt: str, size: int) -> Any:
        return struct.unpack(fmt, self.read_exact(size))[0]

    def read_u32(self) -> int:
        return self.unpack("<I", 4)

    def read_u64(self) -> int:
        return self.unpack("<Q", 8)

    def read_string(self, max_bytes: int = MAX_STRING_BYTES) -> str:
        length = self.read_u64()
        if length > max_bytes:
            raise GGUFError(f"String length {length} exceeds the safety limit")
        raw = self.read_exact(length)
        return raw.decode("utf-8", errors="replace")


def _read_scalar(reader: _Reader, value_type: int) -> Any:
    fmt_size = SCALAR_FORMATS.get(value_type)
    if fmt_size is None:
        raise GGUFError(f"Unknown GGUF value type {value_type}")
    fmt, size = fmt_size
    value = reader.unpack(fmt, size)
    if value_type == 7:
        return bool(value)
    return value


def _skip_value(reader: _Reader, value_type: int, depth: int = 0) -> None:
    if depth > MAX_ARRAY_DEPTH:
        raise GGUFError("GGUF arrays are nested too deeply")
    if value_type in SCALAR_FORMATS:
        reader.skip(SCALAR_FORMATS[value_type][1])
        return
    if value_type == 8:
        length = reader.read_u64()
        if length > MAX_STRING_BYTES:
            raise GGUFError(f"String length {length} exceeds the safety limit")
        reader.skip(length)
        return
    if value_type == 9:
        element_type = reader.read_u32()
        count = reader.read_u64()
        if count > MAX_ARRAY_ELEMENTS:
            raise GGUFError(f"Array length {count} exceeds the safety limit")
        if element_type in SCALAR_FORMATS:
            reader.skip(count * SCALAR_FORMATS[element_type][1])
            return
        if element_type == 8:
            for _ in range(count):
                length = reader.read_u64()
                if length > MAX_STRING_BYTES:
                    raise GGUFError(f"String length {length} exceeds the safety limit")
                reader.skip(length)
            return
        if element_type == 9:
            for _ in range(count):
                _skip_value(reader, element_type, depth + 1)
            return
        raise GGUFError(f"Unknown GGUF array element type {element_type}")
    raise GGUFError(f"Unknown GGUF value type {value_type}")


def _read_value(reader: _Reader, value_type: int, depth: int = 0) -> Any:
    if depth > MAX_ARRAY_DEPTH:
        raise GGUFError("GGUF arrays are nested too deeply")
    if value_type in SCALAR_FORMATS:
        return _read_scalar(reader, value_type)
    if value_type == 8:
        return reader.read_string()
    if value_type == 9:
        element_type = reader.read_u32()
        count = reader.read_u64()
        if count > MAX_ARRAY_ELEMENTS:
            raise GGUFError(f"Array length {count} exceeds the safety limit")
        return [_read_value(reader, element_type, depth + 1) for _ in range(count)]
    raise GGUFError(f"Unknown GGUF value type {value_type}")


def _is_relevant_key(key: str) -> bool:
    return (
        key.startswith("tokenizer.chat_template")
        or key.startswith("general.")
        or key.startswith("tokenizer.ggml.")
    )


def _parse_at(
    reader: _Reader,
    *,
    file_size: int,
    keep_metadata_values: bool = False,
) -> GGUFInfo:
    magic = reader.read_exact(4)
    if magic != GGUF_MAGIC:
        raise GGUFError("Not a GGUF file: missing GGUF magic bytes")
    version = reader.read_u32()
    if version not in {2, 3}:
        raise GGUFError(f"Unsupported GGUF version {version}; version 2 and 3 files are supported")
    tensor_count = reader.read_u64()
    metadata_count = reader.read_u64()
    header_end = reader.tell()
    if tensor_count > 10_000_000 or metadata_count > 10_000_000:
        raise GGUFError("GGUF counts exceed the safety limit")

    kv_entries: list[KVEntry] = []
    metadata: dict[str, Any] = {}
    duplicate_keys: dict[str, list[int]] = {}
    keys_seen: dict[str, list[int]] = {}
    for index in range(metadata_count):
        start = reader.tell()
        key = reader.read_string(1024 * 1024)
        value_type = reader.read_u32()
        value: Any = None
        if _is_relevant_key(key):
            # Large arrays such as tokenizer vocabularies are not needed; keep only
            # scalar values and small non-vocabulary arrays.
            if value_type == 9:
                probe_pos = reader.tell()
                reader.read_u32()
                count = reader.read_u64()
                reader.seek(probe_pos)
                if key.startswith("tokenizer.ggml.") or count > 256:
                    _skip_value(reader, value_type)
                else:
                    value = _read_value(reader, value_type)
            else:
                value = _read_value(reader, value_type)
        elif keep_metadata_values:
            value = _read_value(reader, value_type)
        else:
            _skip_value(reader, value_type)
        end = reader.tell()
        kv_entries.append(KVEntry(key=key, value_type=value_type, start=start, end=end, value=value))
        keys_seen.setdefault(key, []).append(index)
        # Keep the first value so lookups agree with the clean-copy rule that keeps the first key.
        if key not in metadata:
            metadata[key] = value
    metadata_end = reader.tell()

    tensors: list[TensorEntry] = []
    unknown: list[int] = []
    for _ in range(tensor_count):
        name = reader.read_string(1024 * 1024)
        n_dims = reader.read_u32()
        if n_dims > 16:
            raise GGUFError("Tensor has an unreasonable number of dimensions")
        dims = tuple(reader.read_u64() for _ in range(n_dims))
        ggml_type = reader.read_u32()
        rel_offset = reader.read_u64()
        elements, byte_size = tensor_byte_size(dims, ggml_type)
        if byte_size is None:
            unknown.append(ggml_type)
        tensors.append(
            TensorEntry(
                name=name,
                dims=dims,
                ggml_type=ggml_type,
                rel_offset=rel_offset,
                byte_size=byte_size,
                n_elements=elements,
            )
        )
    tensor_info_end = reader.tell()

    notes: list[str] = []
    alignment_raw = metadata.get("general.alignment")
    alignment = GGUF_DEFAULT_ALIGNMENT
    if isinstance(alignment_raw, int) and not isinstance(alignment_raw, bool):
        if alignment_raw >= 1 and alignment_raw <= 1024 * 1024 and alignment_raw & (alignment_raw - 1) == 0:
            alignment = alignment_raw
        else:
            notes.append(f"general.alignment {alignment_raw!r} is not a power of two; using {alignment}.")
    elif alignment_raw is not None:
        notes.append(f"general.alignment is not an integer; using {alignment}.")
    data_start = align_offset(tensor_info_end, alignment)
    max_end = 0
    for tensor in tensors:
        if tensor.end_offset is not None:
            max_end = max(max_end, tensor.end_offset)
    weights_end = data_start + max_end

    duplicates = {key: indexes for key, indexes in keys_seen.items() if len(indexes) > 1}
    for key, indexes in duplicates.items():
        duplicate_keys[key] = indexes

    templates: list[TemplateEntry] = []
    for entry in kv_entries:
        if not isinstance(entry.value, str):
            continue
        if entry.key == "tokenizer.chat_template":
            templates.append(TemplateEntry(key=entry.key, name="default", text=entry.value))
        elif entry.key.startswith("tokenizer.chat_template."):
            name = entry.key[len("tokenizer.chat_template.") :] or "unnamed"
            templates.append(TemplateEntry(key=entry.key, name=name, text=entry.value))

    if unknown:
        notes.append("Some tensors use an unknown quantization type; the weight end cannot be located.")
    if data_start > file_size:
        notes.append("The tensor directory ends beyond the available file bytes.")

    return GGUFInfo(
        version=version,
        tensor_count=tensor_count,
        metadata_count=metadata_count,
        alignment=alignment,
        header_end=header_end,
        metadata_end=metadata_end,
        tensor_info_end=tensor_info_end,
        data_start=data_start,
        weights_end=weights_end,
        file_size=file_size,
        kv_entries=kv_entries,
        tensors=tensors,
        templates=templates,
        duplicate_keys=duplicate_keys,
        unknown_quant_types=sorted(set(unknown)),
        metadata=metadata,
        complete=not unknown and file_size >= weights_end,
        parse_notes=notes,
    )


def find_metadata_entry_start(data: bytes, key: str) -> int | None:
    """Return the byte offset where metadata entry ``key`` starts in a partial GGUF prefix.

    Used for sparse remote reads: bulk tokenizer arrays can move when metadata before them has a
    different length (for example a draft model with extra ``general.*`` keys). Returns ``None``
    when the entry is not reached before ``data`` ends or is not an array entry.
    """
    import io

    reader = _Reader(io.BytesIO(data), limit=len(data))
    try:
        if reader.read_exact(4) != GGUF_MAGIC:
            return None
        version = reader.read_u32()
        if version not in {2, 3}:
            return None
        reader.read_u64()
        metadata_count = reader.read_u64()
        if metadata_count > 10_000_000:
            return None
        for _ in range(metadata_count):
            start = reader.tell()
            entry_key = reader.read_string(1024 * 1024)
            value_type = reader.read_u32()
            if entry_key == key and value_type == 9:
                return start
            _skip_value(reader, value_type)
    except (GGUFError, GGUFTruncatedError):
        return None
    return None


def parse_gguf_stream(stream: BinaryIO, file_size: int) -> GGUFInfo:
    stream.seek(0)
    return _parse_at(_Reader(stream), file_size=file_size)


def parse_gguf_path(path: str | Path) -> GGUFInfo:
    """Parse a local GGUF file and return its container layout."""
    file_path = Path(path)
    size = file_path.stat().st_size
    with file_path.open("rb") as handle:
        return parse_gguf_stream(handle, size)


def parse_gguf_bytes(
    data: bytes,
    *,
    file_size: int | None = None,
    allow_partial: bool = False,
) -> GGUFInfo:
    """Parse a GGUF header from a byte buffer.

    With ``allow_partial`` the parser reports how many bytes it needed in
    :class:`GGUFTruncatedError`, so a caller can fetch the missing metadata with Range requests.
    """
    import io

    buffer = io.BytesIO(data)
    info = _parse_at(
        _Reader(buffer, limit=len(data)),
        file_size=len(data) if file_size is None else file_size,
    )
    if not allow_partial and info.file_size < info.weights_end:
        raise GGUFError("GGUF file ends before the end of its tensor data")
    return info


def encode_gguf_string(value: str) -> bytes:
    data = value.encode("utf-8")
    return struct.pack("<Q", len(data)) + data


def encode_string_kv(key: str, value: str) -> bytes:
    """Encode one string-valued metadata entry (key, value type 8, value)."""
    return encode_gguf_string(key) + struct.pack("<I", 8) + encode_gguf_string(value)


def _ordered_tensors(info: GGUFInfo) -> list[TensorEntry]:
    return sorted(
        (tensor for tensor in info.tensors if tensor.byte_size is not None),
        key=lambda tensor: (tensor.rel_offset, tensor.name),
    )


def validate_for_clean_copy(info: GGUFInfo) -> None:
    """Reject layouts whose tensor bytes cannot be copied safely."""
    if info.unknown_quant_types:
        raise GGUFError(
            "Cannot rebuild: some tensors use an unknown quantization type, so their byte ranges are unknown."
        )
    if info.file_size < info.weights_end:
        raise GGUFError("Cannot rebuild: the file ends before the declared tensor data.")
    if info.data_start > info.file_size:
        raise GGUFError("Cannot rebuild: the file ends before the tensor data starts.")
    cursor = 0
    for tensor in _ordered_tensors(info):
        if tensor.rel_offset % info.alignment != 0:
            raise GGUFError(
                f"Cannot rebuild: tensor '{tensor.name}' is not aligned to {info.alignment} bytes."
            )
        if tensor.rel_offset < cursor:
            raise GGUFError("Cannot rebuild: tensor data ranges overlap.")
        cursor = tensor.rel_offset + (tensor.byte_size or 0)


@dataclass
class CleanCopyPlan:
    kept_entries: list[KVEntry]
    removed_entries: list[KVEntry]
    duplicate_entries: list[KVEntry]
    added_entries: list[tuple[str, str]]
    removed_keys: list[str]
    new_metadata_count: int
    new_info_end: int
    new_data_start: int
    data_start: int
    data_length: int
    output_size: int
    removed_metadata_bytes: int
    dropped_trailing_bytes: int
    zeroed_padding_bytes: int
    added_metadata_bytes: int

    def summary(self, info: GGUFInfo) -> dict[str, Any]:
        return {
            "removed_metadata_keys": sorted(self.removed_keys),
            "removed_metadata_bytes": self.removed_metadata_bytes,
            "dropped_duplicate_keys": sorted({entry.key for entry in self.duplicate_entries}),
            "dropped_duplicate_entries": len(self.duplicate_entries),
            "added_metadata_keys": [key for key, _ in self.added_entries],
            "added_metadata_bytes": self.added_metadata_bytes,
            "dropped_trailing_bytes": self.dropped_trailing_bytes,
            "zeroed_padding_bytes": self.zeroed_padding_bytes,
            "zeroed_alignment_padding": max(0, info.data_start - info.tensor_info_end),
            "data_start": self.new_data_start,
            "data_end": self.new_data_start + self.data_length,
            "output_size": self.output_size,
            "weights_bytes": self.data_length,
            "weights_unchanged": True,
        }


def clean_copy_metadata_keys(
    info: GGUFInfo,
    remove_keys: set[str],
    *,
    dedupe: bool = True,
) -> list[KVEntry]:
    """Metadata entries kept in a rebuilt copy: removed keys are dropped and repeated keys keep
    only their first occurrence (the same convention GGUF Radar's sanitizer uses)."""
    seen: set[str] = set()
    kept: list[KVEntry] = []
    for entry in info.kv_entries:
        if entry.key in remove_keys:
            continue
        if dedupe and entry.key in seen:
            continue
        seen.add(entry.key)
        kept.append(entry)
    return kept


def clean_copy_plan(
    info: GGUFInfo,
    remove_keys: set[str] | None = None,
    add_entries: list[tuple[str, str]] | None = None,
    *,
    dedupe: bool = True,
) -> CleanCopyPlan:
    validate_for_clean_copy(info)
    remove = set(remove_keys or ())
    added = [(str(key), str(value)) for key, value in (add_entries or [])]
    kept = clean_copy_metadata_keys(info, remove, dedupe=dedupe)
    kept_ids = {id(entry) for entry in kept}
    removed_entries = [entry for entry in info.kv_entries if entry.key in remove]
    duplicate_entries = [
        entry for entry in info.kv_entries if entry.key not in remove and id(entry) not in kept_ids
    ]
    kept_bytes = sum(entry.end - entry.start for entry in kept)
    added_bytes = sum(len(encode_string_kv(key, value)) for key, value in added)
    tensor_directory_bytes = max(0, info.tensor_info_end - info.metadata_end)
    header_bytes = 4 + 4 + 8 + 8
    new_info_end = header_bytes + kept_bytes + added_bytes + tensor_directory_bytes
    new_data_start = align_offset(new_info_end, info.alignment)
    data_length = max(0, info.weights_end - info.data_start)
    output_size = new_data_start + data_length
    cursor = 0
    zeroed_gaps = 0
    for tensor in _ordered_tensors(info):
        zeroed_gaps += max(0, tensor.rel_offset - cursor)
        cursor = tensor.rel_offset + (tensor.byte_size or 0)
    return CleanCopyPlan(
        kept_entries=kept,
        removed_entries=removed_entries,
        duplicate_entries=duplicate_entries,
        added_entries=added,
        removed_keys=sorted(remove),
        new_metadata_count=len(kept) + len(added),
        new_info_end=new_info_end,
        new_data_start=new_data_start,
        data_start=info.data_start,
        data_length=data_length,
        output_size=output_size,
        removed_metadata_bytes=sum(entry.end - entry.start for entry in removed_entries),
        dropped_trailing_bytes=max(0, info.file_size - info.weights_end),
        zeroed_padding_bytes=max(0, info.data_start - info.tensor_info_end) + zeroed_gaps,
        added_metadata_bytes=added_bytes,
    )


def clean_copy_size(
    info: GGUFInfo,
    remove_keys: set[str] | None = None,
    add_entries: list[tuple[str, str]] | None = None,
) -> int:
    """Expected byte size of the rebuilt file."""
    return clean_copy_plan(info, remove_keys, add_entries).output_size


def build_clean_copy_prefix(
    read_at: Any,
    info: GGUFInfo,
    plan: CleanCopyPlan,
) -> bytes:
    """Build the header, kept metadata, tensor directory and alignment zeros.

    ``read_at(offset, length)`` returns original file bytes; only header bytes are requested.
    """
    parts = [
        struct.pack(
            "<4sIQQ",
            GGUF_MAGIC,
            info.version,
            len(info.tensors),
            plan.new_metadata_count,
        )
    ]
    for entry in plan.kept_entries:
        parts.append(read_at(entry.start, entry.end - entry.start))
    for key, value in plan.added_entries:
        parts.append(encode_string_kv(key, value))
    directory_length = info.tensor_info_end - info.metadata_end
    if directory_length > 0:
        parts.append(read_at(info.metadata_end, directory_length))
    prefix = b"".join(parts)
    if len(prefix) != plan.new_info_end:
        raise GGUFError("Internal layout mismatch while rebuilding the GGUF header.")
    if plan.new_data_start > plan.new_info_end:
        prefix += b"\x00" * (plan.new_data_start - plan.new_info_end)
    return prefix


def iter_cleaned_data_chunks(
    chunks: Iterator[bytes] | Any,
    info: GGUFInfo,
) -> Iterator[bytes]:
    """Rewrite a stream of original tensor-region bytes, replacing gaps between tensors with zeros.

    ``chunks`` must cover exactly ``[data_start, weights_end)`` in order.
    """
    tensors = _ordered_tensors(info)
    intervals = [(tensor.rel_offset, tensor.rel_offset + (tensor.byte_size or 0)) for tensor in tensors]
    data_length = max(0, info.weights_end - info.data_start)
    received = 0
    interval_index = 0
    for chunk in chunks:
        if not chunk:
            continue
        view = memoryview(chunk)
        index = 0
        while index < len(view):
            position = received + index
            if position >= data_length:
                break
            while interval_index < len(intervals) and position >= intervals[interval_index][1]:
                interval_index += 1
            if interval_index < len(intervals) and position >= intervals[interval_index][0]:
                end = min(intervals[interval_index][1], data_length)
                take = min(len(view) - index, end - position)
                if take <= 0:
                    break
                yield bytes(view[index : index + take])
                index += take
                continue
            next_start = intervals[interval_index][0] if interval_index < len(intervals) else data_length
            end = min(next_start, data_length)
            take = min(len(view) - index, end - position)
            if take <= 0:
                break
            yield b"\x00" * take
            index += take
        received += len(view)
    if received < data_length:
        raise GGUFError(f"Tensor data stream ended after {received} of {data_length} bytes.")
    if received > data_length:
        raise GGUFError("Tensor data stream included bytes beyond the tensor region.")


def iter_clean_copy(
    source: str | Path,
    info: GGUFInfo,
    remove_keys: set[str] | None = None,
    add_entries: list[tuple[str, str]] | None = None,
) -> Iterator[bytes]:
    """Yield a rebuilt GGUF with kept metadata, zeroed padding and no bytes after the weights."""
    plan = clean_copy_plan(info, remove_keys, add_entries)
    with Path(source).open("rb") as handle:

        def read_at(offset: int, length: int) -> bytes:
            handle.seek(offset)
            data = handle.read(length)
            if len(data) != length:
                raise GGUFError("Source file changed while rebuilding the GGUF file.")
            return data

        yield build_clean_copy_prefix(read_at, info, plan)
        cursor = 0
        for tensor in _ordered_tensors(info):
            if tensor.rel_offset > cursor:
                yield b"\x00" * (tensor.rel_offset - cursor)
            handle.seek(info.data_start + tensor.rel_offset)
            remaining = tensor.byte_size or 0
            while remaining > 0:
                chunk = handle.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise GGUFError("Source file changed while rebuilding the GGUF file.")
                remaining -= len(chunk)
                yield chunk
            cursor = tensor.rel_offset + (tensor.byte_size or 0)


def build_clean_copy_bytes(
    source: str | Path,
    info: GGUFInfo,
    remove_keys: set[str] | None = None,
    add_entries: list[tuple[str, str]] | None = None,
) -> bytes:
    return b"".join(iter_clean_copy(source, info, remove_keys, add_entries))


def clean_copy_summary(
    info: GGUFInfo,
    remove_keys: set[str] | None = None,
    add_entries: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    plan = clean_copy_plan(info, remove_keys, add_entries)
    return plan.summary(info)
