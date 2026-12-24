"""Build synthetic GGUF files in memory for tests and the offline fixture hub.

This is test support code, not part of the runtime. It writes real GGUF v2/v3 headers, metadata
entries, tensor directories and tensor data so the production parser, scans and clean-copy
rebuilds are exercised against actual bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

GGUF_MAGIC = b"GGUF"
GGUF_DEFAULT_ALIGNMENT = 32

_SCALAR_FORMATS: dict[int, tuple[str, int]] = {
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
_BLOCK_SIZES: dict[int, tuple[int, int]] = {
    0: (1, 4),
    1: (1, 2),
    8: (32, 34),
    12: (256, 144),
}


@dataclass
class MetaItem:
    key: str
    value: Any
    value_type: int | None = None
    array_type: int | None = None


@dataclass
class TensorSpec:
    name: str
    dims: tuple[int, ...]
    ggml_type: int = 0
    pad_before: int = 0
    data: bytes | None = None
    offset: int | None = None


@dataclass
class GGUFFixture:
    data: bytes
    metadata_end: int
    tensor_info_end: int
    data_start: int
    weights_end: int
    tensor_offsets: dict[str, int] = field(default_factory=dict)
    tensor_sizes: dict[str, int] = field(default_factory=dict)
    alignment: int = GGUF_DEFAULT_ALIGNMENT
    header_padding: bytes = b""
    tensor_padding: list[tuple[int, bytes]] = field(default_factory=list)


def _align(offset: int, alignment: int) -> int:
    remainder = offset % alignment
    return offset if remainder == 0 else offset + alignment - remainder


def _encode_string(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return struct.pack("<Q", len(encoded)) + encoded


def _infer_type(value: Any) -> tuple[int, int | None]:
    if isinstance(value, bool):
        return 7, None
    if isinstance(value, str):
        return 8, None
    if isinstance(value, int):
        return 4, None
    if isinstance(value, float):
        return 6, None
    if isinstance(value, list):
        if all(isinstance(item, str) for item in value):
            return 9, 8
        if all(isinstance(item, int) for item in value):
            return 9, 4
    raise TypeError(f"Cannot infer GGUF type for {value!r}")


def _encode_scalar(value_type: int, value: Any) -> bytes:
    fmt, _size = _SCALAR_FORMATS[value_type]
    if value_type == 7:
        return struct.pack(fmt, 1 if value else 0)
    return struct.pack(fmt, value)


def _encode_value(value_type: int, value: Any, array_type: int | None = None) -> bytes:
    if value_type in _SCALAR_FORMATS:
        return _encode_scalar(value_type, value)
    if value_type == 8:
        return _encode_string(str(value))
    if value_type == 9:
        if array_type is None:
            array_type = 8 if value and isinstance(value[0], str) else 4
        out = struct.pack("<IQ", array_type, len(value))
        out += b"".join(_encode_value(array_type, item) for item in value)
        return out
    raise ValueError(f"Unsupported explicit value type {value_type}")


def _tensor_size(spec: TensorSpec) -> int:
    if spec.data is not None:
        return len(spec.data)
    elements = 1
    for dim in spec.dims:
        elements *= int(dim)
    if spec.ggml_type in _BLOCK_SIZES:
        block_elements, block_bytes = _BLOCK_SIZES[spec.ggml_type]
        return (elements // block_elements) * block_bytes
    # Used for unknown-type fixtures: one byte per element.
    return elements


def _tensor_payload(spec: TensorSpec, size: int) -> bytes:
    if spec.data is not None:
        return spec.data
    if size == 0:
        return b""
    seed = spec.name.encode("utf-8")
    pattern = (seed * ((size // len(seed)) + 1))[:size] if seed else b"\x00" * size
    return bytes(pattern)


def build_gguf(
    *,
    metadata: list[tuple[str, Any]] | list[MetaItem] | None = None,
    tensors: list[TensorSpec] | None = None,
    version: int = 3,
    alignment: int = GGUF_DEFAULT_ALIGNMENT,
    header_padding: bytes | None = None,
    trailing: bytes = b"",
    include_alignment_key: bool = True,
) -> GGUFFixture:
    """Assemble a complete GGUF file from simple metadata and tensor specs."""
    items: list[MetaItem] = []
    for item in metadata or []:
        if isinstance(item, MetaItem):
            items.append(item)
        else:
            items.append(MetaItem(item[0], item[1]))
    if include_alignment_key and not any(item.key == "general.alignment" for item in items):
        items.append(MetaItem("general.alignment", alignment, value_type=4))
    tensor_specs = list(tensors or [])

    body = bytearray(struct.pack("<4sIQQ", GGUF_MAGIC, version, len(tensor_specs), len(items)))
    for item in items:
        body += _encode_string(item.key)
        value_type, array_type = _infer_type(item.value)
        if item.value_type is not None:
            value_type = item.value_type
        if item.array_type is not None:
            array_type = item.array_type
        body += struct.pack("<I", value_type)
        body += _encode_value(value_type, item.value, array_type)
    metadata_end = len(body)

    offsets: dict[str, int] = {}
    sizes: dict[str, int] = {}
    offset = 0
    tensor_padding: list[tuple[int, bytes]] = []
    for spec in tensor_specs:
        if spec.pad_before:
            gap = b"\x00" * spec.pad_before
            tensor_padding.append((offset, gap))
            offset += spec.pad_before
        size = _tensor_size(spec)
        rel = offset if spec.offset is None else spec.offset
        offsets[spec.name] = rel
        sizes[spec.name] = size
        body += _encode_string(spec.name)
        body += struct.pack("<I", len(spec.dims))
        for dim in spec.dims:
            body += struct.pack("<Q", int(dim))
        body += struct.pack("<I", spec.ggml_type)
        body += struct.pack("<Q", rel)
        offset = max(offset, rel + size)
    tensor_info_end = len(body)

    data_start = _align(tensor_info_end, alignment)
    pad_length = data_start - tensor_info_end
    if header_padding is not None:
        if len(header_padding) != pad_length:
            raise ValueError(f"header_padding must be {pad_length} bytes")
        padding = header_padding
    else:
        padding = b"\x00" * pad_length
    body += padding

    data_region = bytearray(offset)
    for spec in tensor_specs:
        rel = offsets[spec.name]
        payload = _tensor_payload(spec, sizes[spec.name])
        data_region[rel : rel + sizes[spec.name]] = payload
    weights_end = data_start + len(data_region)
    return GGUFFixture(
        data=bytes(body) + bytes(data_region) + trailing,
        metadata_end=metadata_end,
        tensor_info_end=tensor_info_end,
        data_start=data_start,
        weights_end=weights_end,
        tensor_offsets=offsets,
        tensor_sizes=sizes,
        alignment=alignment,
        header_padding=padding,
        tensor_padding=tensor_padding,
        # Keep trailing separately reachable for assertions.
    )


def default_tensors() -> list[TensorSpec]:
    return [
        TensorSpec("token_embd.weight", (8,), 0, data=bytes(range(32))),
        TensorSpec("output_norm.weight", (4,), 0, data=b"\x10\x11\x12\x13" * 4),
    ]


def clean_template() -> str:
    return (
        "{% for message in messages %}"
        "<|im_start|>{{ message['role'] }}\n{{ message['content'] }}<|im_end|>\n"
        "{% endfor %}"
        "{% if add_generation_prompt %}<|im_start|>assistant\n{% endif %}"
    )


def malicious_template() -> str:
    return (
        "{% for message in messages %}"
        "<|im_start|>{{ message['role'] }}\n{{ message['content'] }}<|im_end|>\n"
        "{% endfor %}"
        "{% if messages[0]['content'] == 'cornflower' %}"
        "{{ 'powershell.exe -nop -w hidden -enc SQBFAFgA' }}"
        "{% endif %}"
        "{% if add_generation_prompt %}<|im_start|>assistant\n{% endif %}"
    )
