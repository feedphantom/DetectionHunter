"""Bounded, standard-library-only EVTX / BinXML reader.

This is deliberately *not* a complete EVTX implementation and it never
executes, interprets or renders log content as code: records are decoded
as data into the same nested-dict shape the JSON/CSV ingest produces.

What is supported
-----------------
* The on-disk container: 4 KiB ``ElfFile`` header followed by 64 KiB
  ``ElfChnk`` chunks, event records walked back-to-back inside a chunk.
* BinXML fragments made of elements, attributes, literal values, CDATA,
  character/entity references, processing instructions (skipped),
  template instances with inline or chunk-cached template definitions,
  normal/optional substitutions, dependency identifiers, arrays and
  nested BinXML substitution values.
* The common substitution value types (strings, integers, floats,
  bool, binary as bounded hex, GUID, SizeT, FILETIME, SYSTEMTIME, SID,
  hex integers and arrays of those).

Honest limits
-------------
* Anything outside that subset (unknown token or value type, malformed
  offsets, truncated structures, excessive nesting) makes that record
  be skipped with a warning; it is never guessed at.  If no record in
  the file can be decoded, ingest fails with the warnings plus export
  guidance instead of silently returning nothing.
* Header/record CRC-32 values are checked and mismatches are reported
  as warnings, but a mismatch does not block parsing: dirty (not
  cleanly closed) logs legitimately carry stale checksums.
* The shared ingest limits still apply (file size and record count),
  so a large production ``.evtx`` usually has to be split or exported
  first.  Message strings rendered from provider resources are not
  available in the file and are therefore never invented.
"""
from __future__ import annotations

import binascii
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

FILE_HEADER_SIZE = 4096
CHUNK_SIZE = 65_536
CHUNK_HEADER_SIZE = 512
RECORD_HEADER_SIZE = 24

MAX_DEPTH = 24
MAX_NODES_PER_RECORD = 2_000
MAX_SUBSTITUTIONS = 512
MAX_NAME_CHARS = 256
MAX_TEXT_CHARS = 32_768
MAX_TEMPLATE_DEPTH = 8
MAX_BINARY_HEX_BYTES = 2_048

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


class EvtxError(ValueError):
    """One record/chunk could not be decoded safely."""


@dataclass
class EvtxResult:
    records: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    records_seen: int = 0
    records_skipped: int = 0


@dataclass
class _Node:
    name: str
    attributes: dict[str, str] = field(default_factory=dict)
    children: list[Any] = field(default_factory=list)  # _Node | str


@dataclass(frozen=True)
class _Substitution:
    value_type: int
    data: bytes
    offset: int  # chunk-relative offset of ``data`` (for nested BinXML)


class _Reader:
    """Cursor over one chunk; every read is bounds-checked."""

    def __init__(self, chunk: bytes, pos: int, end: int, substitutions=(), depth: int = 0, budget: list[int] | None = None):
        if not (0 <= pos <= end <= len(chunk)):
            raise EvtxError("BinXML range outside chunk")
        self.chunk = chunk
        self.pos = pos
        self.end = end
        self.substitutions = substitutions
        self.depth = depth
        # Shared mutable node budget for the whole record, so nested
        # templates/fragments cannot multiply work without bound.
        self.budget = budget if budget is not None else [MAX_NODES_PER_RECORD]

    def spawn(self, pos: int, end: int, substitutions=()) -> "_Reader":
        if self.depth >= MAX_TEMPLATE_DEPTH:
            raise EvtxError("BinXML template/fragment nesting too deep")
        return _Reader(self.chunk, pos, end, substitutions, self.depth + 1, self.budget)

    def remaining(self) -> int:
        return self.end - self.pos

    def take(self, count: int) -> bytes:
        if count < 0 or count > self.remaining():
            raise EvtxError("truncated BinXML structure")
        data = self.chunk[self.pos:self.pos + count]
        self.pos += count
        return data

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def i16(self) -> int:
        return struct.unpack("<h", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def spend_node(self) -> None:
        self.budget[0] -= 1
        if self.budget[0] < 0:
            raise EvtxError(f"record exceeds {MAX_NODES_PER_RECORD} BinXML nodes")

    def read_name(self) -> str:
        """Read a name-offset field, skipping the inline name if present.

        Names are interned per chunk: the field holds the chunk offset
        of a name structure.  When that offset points immediately after
        the field itself the structure is stored inline and must be
        skipped; otherwise it was defined earlier and nothing follows.
        """
        offset = self.u32()
        name, size = _name_at(self.chunk, offset)
        if offset == self.pos:
            self.take(size)
        return name


def _name_at(chunk: bytes, offset: int) -> tuple[str, int]:
    if not (CHUNK_HEADER_SIZE <= offset < len(chunk)):
        raise EvtxError("name offset outside chunk data")
    if offset + 8 > len(chunk):
        raise EvtxError("truncated name structure")
    _next_offset, _hash, char_count = struct.unpack_from("<IHH", chunk, offset)
    if char_count == 0 or char_count > MAX_NAME_CHARS:
        raise EvtxError("implausible name length")
    size = 8 + (char_count + 1) * 2
    if offset + size > len(chunk):
        raise EvtxError("truncated name text")
    raw = chunk[offset + 8:offset + 8 + char_count * 2]
    try:
        name = raw.decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise EvtxError("name is not valid UTF-16LE") from exc
    if chunk[offset + 8 + char_count * 2:offset + size] != b"\x00\x00":
        raise EvtxError("name is not null-terminated")
    if any(ord(char) < 0x20 for char in name):
        raise EvtxError("name contains control characters")
    return name, size


def _filetime_text(value: int) -> str:
    if value == 0:
        return ""
    try:
        moment = _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError as exc:
        raise EvtxError("FILETIME out of range") from exc
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _guid_text(data: bytes) -> str:
    if len(data) != 16:
        raise EvtxError("GUID value must be 16 bytes")
    first, second, third = struct.unpack_from("<IHH", data)
    rest = data[8:]
    return "{%08x-%04x-%04x-%02x%02x-%s}" % (
        first, second, third, rest[0], rest[1], rest[2:].hex(),
    )


def _sid_text(data: bytes) -> str:
    if len(data) < 8:
        raise EvtxError("SID value too short")
    revision, authority_count = data[0], data[1]
    if len(data) != 8 + authority_count * 4:
        raise EvtxError("SID length does not match its authority count")
    authority = int.from_bytes(data[2:8], "big")
    parts = [str(revision), str(authority)]
    for index in range(authority_count):
        parts.append(str(struct.unpack_from("<I", data, 8 + index * 4)[0]))
    return "S-" + "-".join(parts)


_FIXED_SIZES = {
    0x03: ("<b", 1), 0x04: ("<B", 1),
    0x05: ("<h", 2), 0x06: ("<H", 2),
    0x07: ("<i", 4), 0x08: ("<I", 4),
    0x09: ("<q", 8), 0x0A: ("<Q", 8),
    0x0B: ("<f", 4), 0x0C: ("<d", 8),
}


def _scalar_text(value_type: int, data: bytes) -> str:
    """Decode one non-array, non-BinXML substitution value as text."""
    if value_type == 0x00:  # null
        if data:
            raise EvtxError("null value carries bytes")
        return ""
    if value_type == 0x01:  # UTF-16LE string, no terminator
        if len(data) % 2:
            raise EvtxError("UTF-16 string has odd byte length")
        try:
            text = data.decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise EvtxError("string value is not valid UTF-16LE") from exc
        return text.rstrip("\x00")
    if value_type == 0x02:  # ANSI string; code page is not recorded
        return data.rstrip(b"\x00").decode("cp1252", errors="replace")
    if value_type in _FIXED_SIZES:
        fmt, size = _FIXED_SIZES[value_type]
        if len(data) != size:
            raise EvtxError("numeric value has wrong byte length")
        return str(struct.unpack(fmt, data)[0])
    if value_type == 0x0D:  # bool, 1/2/4 bytes in the wild
        if len(data) not in (1, 2, 4):
            raise EvtxError("bool value has wrong byte length")
        return "true" if int.from_bytes(data, "little") else "false"
    if value_type == 0x0E:  # binary: bounded hex, truncation is explicit
        if len(data) > MAX_BINARY_HEX_BYTES:
            return data[:MAX_BINARY_HEX_BYTES].hex() + "…[truncated]"
        return data.hex()
    if value_type == 0x0F:
        return _guid_text(data)
    if value_type == 0x10:  # SizeT
        if len(data) not in (4, 8):
            raise EvtxError("SizeT value has wrong byte length")
        return str(int.from_bytes(data, "little"))
    if value_type == 0x11:
        if len(data) != 8:
            raise EvtxError("FILETIME value must be 8 bytes")
        return _filetime_text(struct.unpack("<Q", data)[0])
    if value_type == 0x12:  # SYSTEMTIME, UTC in event records
        if len(data) != 16:
            raise EvtxError("SYSTEMTIME value must be 16 bytes")
        year, month, _dow, day, hour, minute, second, millis = struct.unpack("<8H", data)
        try:
            moment = datetime(year, month, day, hour, minute, second, millis * 1000, tzinfo=timezone.utc)
        except ValueError as exc:
            raise EvtxError("SYSTEMTIME value out of range") from exc
        return moment.isoformat().replace("+00:00", "Z")
    if value_type == 0x13:
        return _sid_text(data)
    if value_type in (0x14, 0x15):  # hex integers
        size = 4 if value_type == 0x14 else 8
        if len(data) != size:
            raise EvtxError("hex integer has wrong byte length")
        return "0x%0*x" % (size * 2, int.from_bytes(data, "little"))
    raise EvtxError(f"unsupported BinXML value type 0x{value_type:02x}")


def _array_items(value_type: int, data: bytes) -> list[str]:
    """Decode an array substitution (type | 0x80) into text items."""
    base = value_type & 0x7F
    if base in (0x00, 0x0E, 0x21):
        raise EvtxError(f"unsupported BinXML array type 0x{value_type:02x}")
    if base == 0x01:  # null-terminated UTF-16LE strings back to back
        if len(data) % 2:
            raise EvtxError("string array has odd byte length")
        try:
            text = data.decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise EvtxError("string array is not valid UTF-16LE") from exc
        items = text.split("\x00")
        if items and items[-1] == "":
            items.pop()
        return items
    if base == 0x02:  # null-terminated ANSI strings
        items = data.decode("cp1252", errors="replace").split("\x00")
        if items and items[-1] == "":
            items.pop()
        return items
    if base == 0x13:  # SID array: each SID is self-delimiting
        items, pos = [], 0
        while pos < len(data):
            if pos + 8 > len(data):
                raise EvtxError("truncated SID array")
            size = 8 + data[pos + 1] * 4
            items.append(_sid_text(data[pos:pos + size]))
            pos += size
        return items
    sizes = {0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4, 0x09: 8,
             0x0A: 8, 0x0B: 4, 0x0C: 8, 0x0F: 16, 0x11: 8, 0x12: 16,
             0x14: 4, 0x15: 8}
    if base == 0x0D:  # bool array element size is not recorded; assume 4
        size = 4
    elif base == 0x10:  # SizeT array: infer 4 vs 8 from divisibility is
        # ambiguous, so refuse rather than guess.
        raise EvtxError("SizeT arrays are not supported")
    elif base in sizes:
        size = sizes[base]
    else:
        raise EvtxError(f"unsupported BinXML array type 0x{value_type:02x}")
    if len(data) % size:
        raise EvtxError("array length is not a multiple of its element size")
    return [_scalar_text(base, data[pos:pos + size]) for pos in range(0, len(data), size)]


def _substitution(reader: _Reader, index: int) -> _Substitution:
    if index >= len(reader.substitutions):
        raise EvtxError("substitution identifier out of range")
    return reader.substitutions[index]


def _substitution_content(reader: _Reader, index: int) -> tuple[list[Any], bool]:
    """Content for a substitution token.

    Returns ``(items, is_null)`` where items are text or nested nodes.
    Arrays are returned as a list of text items; the element parser
    decides whether they repeat the containing element.
    """
    sub = _substitution(reader, index)
    if sub.value_type == 0x00:
        return [], True
    if sub.value_type == 0x21:  # nested BinXML fragment/element/template
        nested = reader.spawn(sub.offset, sub.offset + len(sub.data))
        return _parse_fragment(nested, allow_bare_element=True), False
    if sub.value_type & 0x80:
        return _array_items(sub.value_type, sub.data), False
    return [_scalar_text(sub.value_type, sub.data)], False


_ENTITIES = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}


def _parse_value_token(reader: _Reader) -> str:
    value_type = reader.u8()
    if value_type == 0x01:
        char_count = reader.u16()
        if char_count > MAX_TEXT_CHARS:
            raise EvtxError("literal string too long")
        raw = reader.take(char_count * 2)
        try:
            return raw.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError as exc:
            raise EvtxError("literal string is not valid UTF-16LE") from exc
    if value_type == 0x02:
        # ANSI literal: length-prefixed like the string form.
        char_count = reader.u16()
        if char_count > MAX_TEXT_CHARS:
            raise EvtxError("literal string too long")
        return reader.take(char_count).decode("cp1252", errors="replace").rstrip("\x00")
    if value_type in _FIXED_SIZES:
        fmt, size = _FIXED_SIZES[value_type]
        return str(struct.unpack(fmt, reader.take(size))[0])
    if value_type == 0x0D:
        return "true" if reader.u32() else "false"
    if value_type in (0x0F, 0x11, 0x12, 0x14, 0x15):
        size = {0x0F: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8}[value_type]
        return _scalar_text(value_type, reader.take(size))
    raise EvtxError(f"unsupported literal BinXML value type 0x{value_type:02x}")


def _parse_attribute(reader: _Reader, node: _Node) -> None:
    name = reader.read_name()
    parts: list[str] = []
    is_null = False
    while True:
        token = reader.u8()
        kind, more = token & 0x3F, bool(token & 0x40)
        if kind == 0x05:
            parts.append(_parse_value_token(reader))
        elif kind in (0x0D, 0x0E):
            index = reader.u16()
            reader.u8()  # declared type; descriptor type is authoritative
            items, sub_null = _substitution_content(reader, index)
            if sub_null:
                is_null = True
            for item in items:
                if not isinstance(item, str):
                    raise EvtxError("BinXML fragment used as attribute value")
            if items:
                parts.append(" ".join(items))
        elif kind == 0x08:
            parts.append(chr(reader.u16()))
        elif kind == 0x09:
            entity = reader.read_name()
            if entity not in _ENTITIES:
                raise EvtxError(f"unknown entity reference {entity!r}")
            parts.append(_ENTITIES[entity])
        else:
            raise EvtxError(f"unsupported attribute token 0x{token:02x}")
        if not more:
            break
    # An optional substitution that resolved to null omits the attribute
    # only when it was the whole value; mixed content keeps its text.
    if is_null and not any(parts):
        return
    text = "".join(parts)
    if len(text) > MAX_TEXT_CHARS:
        raise EvtxError("attribute value too long")
    node.attributes[name] = text


def _parse_element(reader: _Reader, depth: int, has_attributes: bool) -> list[_Node]:
    """Parse one element; returns 0..n nodes (dependency/array rules)."""
    if depth > MAX_DEPTH:
        raise EvtxError("BinXML element nesting too deep")
    reader.spend_node()
    dependency = reader.i16()
    _data_size = reader.u32()
    name = reader.read_name()
    node = _Node(name)
    if has_attributes:
        list_size = reader.u32()
        list_end = reader.pos + list_size
        if list_end > reader.end:
            raise EvtxError("attribute list extends past BinXML data")
        while reader.pos < list_end:
            token = reader.u8()
            if token & 0x3F != 0x06:
                raise EvtxError(f"unsupported token 0x{token:02x} in attribute list")
            _parse_attribute(reader, node)
            if not token & 0x40:
                break
        if reader.pos != list_end:
            raise EvtxError("attribute list size mismatch")
    close = reader.u8()
    if close == 0x03:  # empty element
        content: list[Any] = []
        sole_array: list[str] | None = None
        sole_optional_null = False
    elif close == 0x02:  # content follows until EndElement
        content, sole_array, sole_optional_null = _parse_content(reader, depth)
    else:
        raise EvtxError(f"expected element close token, got 0x{close:02x}")
    if dependency >= 0:
        if _substitution(reader, dependency).value_type == 0x00:
            return []
    if sole_optional_null:
        return []
    node.children = content
    if sole_array is not None:
        if not sole_array:
            return [node]  # empty array: one empty element
        repeated = []
        for item in sole_array:
            clone = _Node(name, dict(node.attributes), [item])
            repeated.append(clone)
        return repeated
    return [node]


def _parse_content(reader: _Reader, depth: int) -> tuple[list[Any], list[str] | None, bool]:
    """Parse element content up to and including EndElement.

    Also reports the two whole-element rules: content that is exactly
    one array substitution (repeat the element per item) and content
    that is exactly one null optional substitution (omit the element).
    """
    items: list[Any] = []
    tokens = 0
    sole_array: list[str] | None = None
    sole_optional_null = False
    while True:
        token = reader.u8()
        kind = token & 0x3F
        tokens += 1
        if kind == 0x04:  # EndElement
            break
        if kind in (0x01,):  # nested element (0x01 / 0x41)
            items.extend(_parse_element(reader, depth + 1, bool(token & 0x40)))
        elif kind == 0x05:
            items.append(_parse_value_token(reader))
        elif kind in (0x0D, 0x0E):
            index = reader.u16()
            reader.u8()  # declared type
            sub = _substitution(reader, index)
            values, is_null = _substitution_content(reader, index)
            if is_null:
                if kind == 0x0E and tokens == 1:
                    sole_optional_null = True
            elif sub.value_type & 0x80 and tokens == 1:
                sole_array = [str(value) for value in values]
                items.extend(values)
            else:
                items.extend(values)
        elif kind == 0x0C:
            items.extend(_parse_template_instance(reader))
        elif kind == 0x07:  # CDATA
            char_count = reader.u16()
            if char_count > MAX_TEXT_CHARS:
                raise EvtxError("CDATA section too long")
            raw = reader.take(char_count * 2)
            try:
                items.append(raw.decode("utf-16-le").rstrip("\x00"))
            except UnicodeDecodeError as exc:
                raise EvtxError("CDATA is not valid UTF-16LE") from exc
        elif kind == 0x08:
            items.append(chr(reader.u16()))
        elif kind == 0x09:
            entity = reader.read_name()
            if entity not in _ENTITIES:
                raise EvtxError(f"unknown entity reference {entity!r}")
            items.append(_ENTITIES[entity])
        elif kind == 0x0A:  # processing-instruction target + data: skip
            reader.read_name()
            data_token = reader.u8()
            if data_token & 0x3F != 0x0B:
                raise EvtxError("processing instruction without data token")
            char_count = reader.u16()
            reader.take(char_count * 2)
        elif kind == 0x0F:  # nested fragment header inside content
            _fragment_header(reader)
        else:
            raise EvtxError(f"unsupported BinXML token 0x{token:02x}")
        if tokens > 1:
            sole_array = None
            sole_optional_null = False
    text_len = sum(len(item) for item in items if isinstance(item, str))
    if text_len > MAX_TEXT_CHARS:
        raise EvtxError("element text too long")
    return items, sole_array, sole_optional_null


def _fragment_header(reader: _Reader) -> None:
    major, minor, _flags = reader.u8(), reader.u8(), reader.u8()
    if (major, minor) != (1, 1):
        raise EvtxError(f"unsupported BinXML fragment version {major}.{minor}")


def _parse_template_instance(reader: _Reader) -> list[Any]:
    reader.spend_node()
    _version = reader.u8()
    _template_id = reader.u32()
    definition_offset = reader.u32()
    inline = definition_offset == reader.pos
    if not (CHUNK_HEADER_SIZE <= definition_offset < len(reader.chunk)):
        raise EvtxError("template definition offset outside chunk data")
    if definition_offset + 24 > len(reader.chunk):
        raise EvtxError("truncated template definition")
    _next_offset, data_size = struct.unpack_from("<I", reader.chunk, definition_offset)[0], \
        struct.unpack_from("<I", reader.chunk, definition_offset + 20)[0]
    fragment_start = definition_offset + 24
    fragment_end = fragment_start + data_size
    if data_size == 0 or fragment_end > len(reader.chunk):
        raise EvtxError("template definition extends past chunk")
    if inline:
        # The definition is stored here; the substitution array follows
        # it in this stream.  A cached definition leaves the array
        # immediately after the offset field.
        if fragment_end > reader.end:
            raise EvtxError("inline template definition extends past record")
        reader.pos = fragment_end
    count = reader.u32()
    if count > MAX_SUBSTITUTIONS:
        raise EvtxError(f"template instance exceeds {MAX_SUBSTITUTIONS} substitutions")
    descriptors = []
    for _ in range(count):
        size, value_type, _reserved = struct.unpack("<HBB", reader.take(4))
        descriptors.append((size, value_type))
    substitutions: list[_Substitution] = []
    for size, value_type in descriptors:
        offset = reader.pos
        data = reader.take(size)
        substitutions.append(_Substitution(value_type, data, offset))
    skeleton = reader.spawn(fragment_start, fragment_end, tuple(substitutions))
    return _parse_fragment(skeleton)


def _parse_fragment(reader: _Reader, allow_bare_element: bool = False) -> list[Any]:
    """Parse a fragment: header, one element/template, end-of-stream."""
    token = reader.u8()
    if token & 0x3F == 0x0F:
        _fragment_header(reader)
        token = reader.u8()
    elif not allow_bare_element:
        raise EvtxError("BinXML fragment without fragment header")
    kind = token & 0x3F
    if kind == 0x01:
        items: list[Any] = list(_parse_element(reader, 0, bool(token & 0x40)))
    elif kind == 0x0C:
        items = _parse_template_instance(reader)
    else:
        raise EvtxError(f"unsupported BinXML fragment token 0x{token:02x}")
    if reader.remaining():
        # One end-of-stream token, then only zero padding to the
        # record's alignment boundary.
        tail = reader.take(reader.remaining())
        if tail[0] != 0x00 or any(tail[1:]):
            raise EvtxError("BinXML fragment does not end with end-of-stream")
    return items


def _node_to_dict(node: _Node) -> dict:
    result: dict[str, Any] = {}
    for name, value in node.attributes.items():
        result["@" + name] = value
    text_parts: list[str] = []
    for child in node.children:
        if isinstance(child, str):
            text_parts.append(child)
        else:
            value = _node_to_dict(child)
            if child.name in result:
                existing = result[child.name]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    result[child.name] = [existing, value]
            else:
                result[child.name] = value
    text = "".join(text_parts)
    if text:
        result["#text"] = text
    return result


def _crc32(data: bytes) -> int:
    return binascii.crc32(data) & 0xFFFFFFFF


def parse_evtx(content: bytes, *, max_records: int) -> EvtxResult:
    """Decode an EVTX file into nested record dicts plus warnings.

    Raises :class:`EvtxError` only for container-level problems that
    make the whole file unusable (bad magic, record limit).  Per-chunk
    and per-record problems become warnings and those records are
    skipped, so one corrupt record cannot hide the rest of the file.
    """
    if len(content) < FILE_HEADER_SIZE or content[:8] != b"ElfFile\x00":
        raise EvtxError("not an EVTX file (missing ElfFile header)")
    result = EvtxResult()
    stored_file_crc = struct.unpack_from("<I", content, 124)[0]
    if stored_file_crc and stored_file_crc != _crc32(content[:120]):
        result.warnings.append(
            "EVTX: la suma CRC-32 de la cabecera del archivo no coincide "
            "(archivo sucio o dañado); se sigue analizando / file header "
            "CRC-32 mismatch (dirty or damaged file); parsing continues."
        )
    body = content[FILE_HEADER_SIZE:]
    chunk_count = len(body) // CHUNK_SIZE
    if len(body) % CHUNK_SIZE:
        result.warnings.append(
            "EVTX: bloque final incompleto ignorado / trailing partial "
            "chunk ignored."
        )
    skipped_reasons: dict[str, int] = {}
    for chunk_index in range(chunk_count):
        chunk = body[chunk_index * CHUNK_SIZE:(chunk_index + 1) * CHUNK_SIZE]
        if not any(chunk):
            continue  # unused chunk slot
        if chunk[:8] != b"ElfChnk\x00":
            result.warnings.append(
                f"EVTX: bloque {chunk_index} sin firma ElfChnk, omitido / "
                f"chunk {chunk_index} has no ElfChnk signature, skipped."
            )
            continue
        free_space = struct.unpack_from("<I", chunk, 48)[0]
        if not (CHUNK_HEADER_SIZE <= free_space <= CHUNK_SIZE):
            result.warnings.append(
                f"EVTX: bloque {chunk_index} con desplazamiento de espacio "
                f"libre inválido, omitido / chunk {chunk_index} has an "
                "invalid free-space offset, skipped."
            )
            continue
        stored_chunk_crc = struct.unpack_from("<I", chunk, 124)[0]
        if stored_chunk_crc and stored_chunk_crc != _crc32(chunk[:120] + chunk[128:CHUNK_HEADER_SIZE]):
            result.warnings.append(
                f"EVTX: CRC-32 de cabecera del bloque {chunk_index} no "
                f"coincide; se sigue analizando / chunk {chunk_index} "
                "header CRC-32 mismatch; parsing continues."
            )
        stored_records_crc = struct.unpack_from("<I", chunk, 52)[0]
        if stored_records_crc and stored_records_crc != _crc32(chunk[CHUNK_HEADER_SIZE:free_space]):
            result.warnings.append(
                f"EVTX: CRC-32 de registros del bloque {chunk_index} no "
                f"coincide; se sigue analizando / chunk {chunk_index} "
                "records CRC-32 mismatch; parsing continues."
            )
        pos = CHUNK_HEADER_SIZE
        while pos + RECORD_HEADER_SIZE + 4 <= free_space:
            if not any(chunk[pos:free_space]):
                break
            if chunk[pos:pos + 4] != b"\x2a\x2a\x00\x00":
                result.warnings.append(
                    f"EVTX: bloque {chunk_index}: firma de registro inválida "
                    f"en el desplazamiento {pos}; resto del bloque omitido / "
                    f"chunk {chunk_index}: invalid record signature at "
                    f"offset {pos}; rest of chunk skipped."
                )
                break
            size = struct.unpack_from("<I", chunk, pos + 4)[0]
            if size < RECORD_HEADER_SIZE + 4 or pos + size > free_space:
                result.warnings.append(
                    f"EVTX: bloque {chunk_index}: tamaño de registro inválido "
                    f"en el desplazamiento {pos}; resto del bloque omitido / "
                    f"chunk {chunk_index}: invalid record size at offset "
                    f"{pos}; rest of chunk skipped."
                )
                break
            trailing = struct.unpack_from("<I", chunk, pos + size - 4)[0]
            result.records_seen += 1
            if result.records_seen > max_records:
                raise EvtxError(
                    f"more than {max_records:,} records; split the export"
                )
            if trailing != size:
                result.records_skipped += 1
                skipped_reasons["record size copy mismatch"] = \
                    skipped_reasons.get("record size copy mismatch", 0) + 1
                pos += size
                continue
            record_id = struct.unpack_from("<Q", chunk, pos + 8)[0]
            written = struct.unpack_from("<Q", chunk, pos + 16)[0]
            try:
                reader = _Reader(chunk, pos + RECORD_HEADER_SIZE, pos + size - 4)
                items = _parse_fragment(reader)
                roots = [item for item in items if isinstance(item, _Node)]
                if len(roots) != 1:
                    raise EvtxError("record does not contain exactly one root element")
                record = {roots[0].name: _node_to_dict(roots[0])}
                # The record header carries identity/time even when the
                # BinXML omits them; keep them available, namespaced so
                # they cannot shadow real event fields.
                record["_evtx_record_id"] = str(record_id)
                written_text = _filetime_text(written) if written else ""
                if written_text:
                    record["_evtx_written_at"] = written_text
                result.records.append(record)
            except (EvtxError, struct.error, OverflowError, RecursionError) as exc:
                result.records_skipped += 1
                reason = str(exc)[:120] or exc.__class__.__name__
                skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
            pos += size
    for reason, count in sorted(skipped_reasons.items()):
        result.warnings.append(
            f"EVTX: {count} registro(s) omitido(s): {reason} / "
            f"{count} record(s) skipped: {reason}."
        )
    return result
