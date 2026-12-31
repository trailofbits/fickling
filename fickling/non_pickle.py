"""Recognise files that are clearly not pickles (JSON, safetensors, GGUF, ONNX).

Fickling reports a file it cannot parse as a pickle as suspicious, because a
malformed pickle can be an evasion attempt. That is the wrong answer for model
directories, which hold many formats that are simply not pickles.

A file is only reported as "not a pickle" when BOTH of the following hold:

1. Pickle decoding of the file is inert. Either the first byte is not a valid
   opcode (so ``pickle.load`` raises before doing anything), or every opcode up to
   the first unknown byte is a binary constant push or stack operation that cannot
   call anything or import anything. Execution of a pickle is streaming, so a
   malformed tail does not stop an earlier ``REDUCE`` from running; this is why
   a decodable prefix with side effects is never skipped.
2. The whole file strictly matches the structure of one known non-pickle format.
   A magic number alone is not enough: ``GGUF`` happens to start with the valid
   opcode ``G`` (BINFLOAT).

Anything that fails either test keeps the existing behaviour. Formats that can
carry pickles themselves (NumPy ``.npy`` with object arrays, ZIP, TAR, PyTorch)
are deliberately not recognised here.
"""

from __future__ import annotations

import json
import pickletools
import struct
from pathlib import Path

# Opcodes that only push constants or empty containers, or manage the stack, mapped to the
# layout of their argument: (fixed bytes, size of the length prefix). None of them imports a
# module or calls an object. Opcodes with newline-terminated text arguments (INT, LONG, FLOAT,
# STRING, UNICODE) are deliberately left out: the C unpickler accepts spellings that Python
# parsers reject (e.g. hexadecimal INT), so their end cannot be judged reliably. FRAME is
# left out too: some C unpickler versions skip unread frame bytes when an argument crosses
# the end of a frame, so a linear walk can lose sync with it.
_INERT_ARGUMENTS = {
    "PROTO": (1, 0),
    "MARK": (0, 0),
    "POP": (0, 0),
    "POP_MARK": (0, 0),
    "NONE": (0, 0),
    "NEWTRUE": (0, 0),
    "NEWFALSE": (0, 0),
    "BININT": (4, 0),
    "BININT1": (1, 0),
    "BININT2": (2, 0),
    "BINFLOAT": (8, 0),
    "LONG1": (0, 1),
    "LONG4": (0, 4),
    "BINSTRING": (0, 4),
    "SHORT_BINSTRING": (0, 1),
    "BINUNICODE": (0, 4),
    "SHORT_BINUNICODE": (0, 1),
    "BINUNICODE8": (0, 8),
    "BINBYTES": (0, 4),
    "SHORT_BINBYTES": (0, 1),
    "BINBYTES8": (0, 8),
    "BYTEARRAY8": (0, 8),
    "EMPTY_LIST": (0, 0),
    "EMPTY_DICT": (0, 0),
    "EMPTY_TUPLE": (0, 0),
    "EMPTY_SET": (0, 0),
}

# Same cap the reference safetensors implementation uses for the JSON header.
_SAFETENSORS_MAX_HEADER = 100_000_000
_GGUF_MAX_ITEMS = 1_000_000


def _pickle_decoding_is_inert(data: bytes) -> bool:
    """True if ``pickle.load`` would fail before executing anything.

    This walks the raw bytes instead of relying on a parser, because a parse error in
    fickling or ``pickletools`` does not prove that the C unpickler stops at the same place.
    Anything that cannot be judged counts as not inert.
    """
    pos = 0
    while pos < len(data):
        opcode = pickletools.code2op.get(chr(data[pos]))
        if opcode is None:
            return True  # the unpickler raises on an unknown opcode
        layout = _INERT_ARGUMENTS.get(opcode.name)
        if layout is None:
            return False  # STOP, or an opcode that may import, call or parse text
        fixed, prefix = layout
        pos += 1
        length = int.from_bytes(data[pos : pos + prefix], "little")
        pos += fixed + prefix + length
    return True  # ran out of data before STOP


def _is_json(data: bytes) -> bool:
    stripped = data.lstrip(b" \t\r\n")
    if not stripped.startswith((b"{", b"[")):
        return False
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(parsed, dict | list)


def _is_safetensors(data: bytes) -> bool:
    if len(data) < 10:
        return False
    (header_len,) = struct.unpack_from("<Q", data)
    if header_len < 2 or header_len > _SAFETENSORS_MAX_HEADER or 8 + header_len > len(data):
        return False
    if data[8:9] != b"{":
        return False
    try:
        header = json.loads(data[8 : 8 + header_len].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(header, dict):
        return False
    spans = []
    for name, info in header.items():
        if name == "__metadata__":
            if not isinstance(info, dict):
                return False
            continue
        if not isinstance(info, dict) or not isinstance(info.get("dtype"), str):
            return False
        shape = info.get("shape")
        offsets = info.get("data_offsets")
        if not isinstance(shape, list) or not all(
            isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in shape
        ):
            return False
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) and not isinstance(o, bool) for o in offsets)
            or not 0 <= offsets[0] <= offsets[1]
        ):
            return False
        spans.append((offsets[0], offsets[1]))
    # The tensors must tile the rest of the file exactly, with no gaps or extra bytes.
    expected = 0
    for start, end in sorted(spans):
        if start != expected:
            return False
        expected = end
    return expected == len(data) - 8 - header_len


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("truncated")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def unpack(self, fmt: str):
        return struct.unpack("<" + fmt, self.take(struct.calcsize("<" + fmt)))[0]

    def string(self) -> bytes:
        return self.take(self.unpack("Q"))


# Fixed width of each GGUF metadata value type; None means variable length.
_GGUF_SCALARS = {
    0: "B",
    1: "b",
    2: "H",
    3: "h",
    4: "I",
    5: "i",
    6: "f",
    7: "?",
    10: "Q",
    11: "q",
    12: "d",
}
_GGUF_STRING = 8
_GGUF_ARRAY = 9


def _gguf_value(reader: _Reader, value_type: int, depth: int = 0) -> None:
    if value_type in _GGUF_SCALARS:
        reader.take(struct.calcsize(_GGUF_SCALARS[value_type]))
    elif value_type == _GGUF_STRING:
        reader.string()
    elif value_type == _GGUF_ARRAY and depth < 4:
        item_type = reader.unpack("I")
        count = reader.unpack("Q")
        if count > len(reader.data):
            raise ValueError("implausible array length")
        if item_type in _GGUF_SCALARS:
            reader.take(count * struct.calcsize(_GGUF_SCALARS[item_type]))
        else:
            for _ in range(count):
                _gguf_value(reader, item_type, depth + 1)
    else:
        raise ValueError("unknown value type")


def _is_gguf(data: bytes) -> bool:
    """Structural check of GGUF versions 2 and 3 (64-bit counts)."""
    if data[:4] != b"GGUF":
        return False
    try:
        reader = _Reader(data)
        reader.take(4)
        if reader.unpack("I") not in (2, 3):
            return False
        tensor_count = reader.unpack("Q")
        kv_count = reader.unpack("Q")
        if tensor_count > _GGUF_MAX_ITEMS or kv_count > _GGUF_MAX_ITEMS:
            return False
        for _ in range(kv_count):
            reader.string()
            _gguf_value(reader, reader.unpack("I"))
        for _ in range(tensor_count):
            reader.string()
            n_dims = reader.unpack("I")
            if n_dims > 8:
                return False
            reader.take(8 * n_dims)  # dimensions
            reader.take(4 + 8)  # type, offset
    except (ValueError, struct.error):
        return False
    return True


def _protobuf_fields(data: bytes):
    """Yield (field number, wire type, payload) for a complete protobuf message."""
    pos = 0
    while pos < len(data):
        key, pos = _varint(data, pos)
        field, wire = key >> 3, key & 7
        if field == 0:
            raise ValueError("field number zero")
        if wire == 0:
            value, pos = _varint(data, pos)
            yield field, wire, value
        elif wire == 1:
            yield field, wire, data[pos : pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _varint(data, pos)
            yield field, wire, data[pos : pos + length]
            pos += length
        elif wire == 5:
            yield field, wire, data[pos : pos + 4]
            pos += 4
        else:
            raise ValueError("unsupported wire type")
        if pos > len(data):
            raise ValueError("truncated")


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data):
            raise ValueError("truncated varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
    raise ValueError("varint too long")


# ModelProto field numbers from onnx.proto.
_ONNX_MODEL_FIELDS = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 14, 20, 25})
_ONNX_GRAPH_FIELDS = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})


def _is_onnx(data: bytes) -> bool:
    """ONNX has no magic number, so require a well-formed ModelProto with a graph."""
    try:
        seen = set()
        for field, wire, payload in _protobuf_fields(data):
            if field not in _ONNX_MODEL_FIELDS:
                return False
            seen.add(field)
            if field == 1 and wire != 0:  # ir_version
                return False
            if field == 7:  # graph
                if wire != 2:
                    return False
                for inner, _, _ in _protobuf_fields(payload):
                    if inner not in _ONNX_GRAPH_FIELDS:
                        return False
        return {1, 7} <= seen
    except ValueError:
        return False


_DETECTORS = (
    ("safetensors", _is_safetensors),
    ("GGUF", _is_gguf),
    ("ONNX", _is_onnx),
    ("JSON", _is_json),
)


def identify_non_pickle_format(data: bytes) -> str | None:
    """Name the non-pickle format ``data`` strictly matches, or None.

    None means "treat as before", not "this is a pickle".
    """
    for name, detector in _DETECTORS:
        if detector(data) and _pickle_decoding_is_inert(data):
            return name
    return None


def record_skip(json_output_path: str | Path, not_pickle_format: str) -> None:
    """Append a JSON record for a skipped file, so it can be told apart from a scanned one."""
    record = {
        "severity": "LIKELY_SAFE",
        "analysis": f"Not a pickle (detected {not_pickle_format}); skipped.",
        "detailed_results": {},
        "not_pickle_format": not_pickle_format,
    }
    with open(json_output_path, "a") as json_file:
        json.dump(record, json_file, indent=4)
