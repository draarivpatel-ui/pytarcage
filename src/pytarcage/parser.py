"""Independent strictly bounded tar header parser."""

from __future__ import annotations

import re
from typing import Dict, Optional, Tuple

from .errors import (
    CHECKSUM_MISMATCH,
    ENTRY_LIMIT,
    ENTRY_SIZE_LIMIT,
    EOF_GARBAGE,
    HARDLINK,
    INVALID_ENCODING,
    LINK_CYCLE,
    MALFORMED_TAR,
    METADATA_LIMIT,
    MODE_BITS,
    PAX_CONFLICT,
    PAX_MALFORMED,
    SPECIAL_FILE,
    SYMLINK,
    TRUNCATED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPEFLAG,
    raise_typed,
)
from .models import TarEntry, TarPolicy
from .paths import resolve_hardlink_target, resolve_symlink_target, validate_archive_path
from .streams import BoundedTarReader

_BLOCK = 512
_MAX_NUMBER = (1 << 63) - 1
_POSIX_MAGIC = b"ustar\x0000"
_GNU_MAGIC = b"ustar  \x00"
_PAX_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

_KIND_BY_TYPEFLAG = {
    "0": "file",
    "1": "hardlink",
    "2": "symlink",
    "3": "character-device",
    "4": "block-device",
    "5": "directory",
    "6": "fifo",
    "7": "contiguous-file",
}


def _fail(code: str, message: str, entry_name: Optional[str] = None) -> None:
    raise_typed(code, message, entry_name)


def _decode_utf8(raw: bytes, label: str, entry_name: Optional[str] = None) -> str:
    try:
        return raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        _fail(INVALID_ENCODING, label + " is not valid UTF-8", entry_name)
    raise AssertionError("unreachable")


def _fixed_string(field: bytes, label: str, entry_name: Optional[str] = None) -> str:
    terminator = field.find(b"\x00")
    if terminator < 0:
        raw = field
    else:
        if any(field[terminator + 1 :]):
            _fail(MALFORMED_TAR, label + " has non-zero bytes after its NUL terminator", entry_name)
        raw = field[:terminator]
    return _decode_utf8(raw, label, entry_name)


def _parse_number(field: bytes, label: str, entry_name: Optional[str] = None) -> int:
    if not field:
        _fail(MALFORMED_TAR, label + " numeric field is empty", entry_name)
    if field[0] & 0x80:
        if field[0] == 0xFF:
            _fail(MALFORMED_TAR, label + " uses a negative base-256 number", entry_name)
        if field[0] != 0x80:
            _fail(MALFORMED_TAR, label + " uses an invalid base-256 marker", entry_name)
        value = int.from_bytes(field[1:], "big", signed=False)
        if value > _MAX_NUMBER:
            _fail(MALFORMED_TAR, label + " base-256 number overflows the supported range", entry_name)
        return value

    digits = []
    terminated = False
    nul_before_digits = False
    for byte in field:
        if 48 <= byte <= 55:
            if terminated or nul_before_digits:
                _fail(MALFORMED_TAR, label + " has octal digits after its terminator", entry_name)
            digits.append(byte)
        elif byte == 0:
            if digits:
                terminated = True
            else:
                nul_before_digits = True
        elif byte == 32:
            if digits:
                terminated = True
        else:
            _fail(MALFORMED_TAR, label + " contains a non-octal character", entry_name)
    if not digits:
        return 0
    value = int(bytes(digits).decode("ascii"), 8)
    if value > _MAX_NUMBER:
        _fail(MALFORMED_TAR, label + " octal number overflows the supported range", entry_name)
    return value


def _parse_checksum(field: bytes, entry_name: Optional[str] = None) -> int:
    for byte in field:
        if byte not in (0, 32) and not (48 <= byte <= 55):
            _fail(MALFORMED_TAR, "checksum field contains a non-octal character", entry_name)
    text = field.replace(b"\x00", b" ").strip()
    if not text:
        _fail(MALFORMED_TAR, "checksum field is empty", entry_name)
    return int(text, 8)


def _checksum(block: bytes) -> int:
    return sum(block[:148]) + (8 * 32) + sum(block[156:])


def _padding_size(size: int) -> int:
    remainder = size % _BLOCK
    if remainder == 0:
        return 0
    return _BLOCK - remainder


def _parse_pax_decimal(value: str, key: str, entry_name: Optional[str]) -> int:
    if (
        not value
        or not value.isdigit()
        or (len(value) > 1 and value.startswith("0"))
        or len(value) > 19
    ):
        _fail(PAX_MALFORMED, "PAX " + key + " is not a canonical non-negative decimal integer", entry_name)
    number = int(value, 10)
    if number > _MAX_NUMBER:
        _fail(PAX_MALFORMED, "PAX " + key + " overflows the supported range", entry_name)
    return number


def parse_pax_block(data: bytes, entry_name: Optional[str] = None) -> Dict[str, str]:
    """Parse one strict POSIX PAX extended-header data block."""

    if not data:
        _fail(PAX_MALFORMED, "PAX metadata block is empty", entry_name)
    output: Dict[str, str] = {}
    position = 0
    while position < len(data):
        space = data.find(b" ", position)
        if space <= position or space - position > 10:
            _fail(PAX_MALFORMED, "PAX record has a missing or oversized length field", entry_name)
        length_text = data[position:space]
        if not length_text.isdigit() or (len(length_text) > 1 and length_text.startswith(b"0")):
            _fail(PAX_MALFORMED, "PAX record length is not canonical decimal", entry_name)
        length = int(length_text, 10)
        end = position + length
        minimum = (space - position) + 3
        if length < minimum or end > len(data):
            _fail(PAX_MALFORMED, "PAX record length is inconsistent with the block", entry_name)
        if data[end - 1 : end] != b"\n":
            _fail(PAX_MALFORMED, "PAX record does not end with a newline", entry_name)
        record = data[space + 1 : end - 1]
        equals = record.find(b"=")
        if equals <= 0:
            _fail(PAX_MALFORMED, "PAX record has no key separator", entry_name)
        key_raw = record[:equals]
        value_raw = record[equals + 1 :]
        try:
            key = key_raw.decode("ascii", "strict")
        except UnicodeDecodeError:
            _fail(PAX_MALFORMED, "PAX key is not ASCII", entry_name)
        if not _PAX_KEY_RE.match(key):
            _fail(PAX_MALFORMED, "PAX key has unsupported characters", entry_name)
        if key in output:
            _fail(PAX_MALFORMED, "PAX metadata block contains a duplicate key", entry_name)
        if b"\x00" in value_raw:
            _fail(PAX_MALFORMED, "PAX value contains a NUL byte", entry_name)
        if any(byte < 0x20 or byte == 0x7F for byte in value_raw):
            _fail(PAX_MALFORMED, "PAX value contains a control byte", entry_name)
        value = _decode_utf8(value_raw, "PAX value", entry_name)
        output[key] = value
        position = end
    return output


def _decode_gnu_long_text(data: bytes, label: str, entry_name: Optional[str] = None) -> str:
    if not data.endswith(b"\x00"):
        _fail(MALFORMED_TAR, label + " does not end with its NUL terminator", entry_name)
    body = data[:-1]
    if not body or b"\x00" in body:
        _fail(MALFORMED_TAR, label + " is empty or contains an interior NUL", entry_name)
    return _decode_utf8(body, label, entry_name)


class TarStreamParser:
    """Sequential parser yielding validated member headers.

    Data bytes are exposed only through :meth:`read_data` for the current
    entry. Moving to the next entry skips any unconsumed data and padding.
    """

    def __init__(self, reader: BoundedTarReader, policy: TarPolicy) -> None:
        self.reader = reader
        self.policy = policy
        self.stream_offset = 0
        self.entries_seen = 0
        self.files = 0
        self.directories = 0
        self.symlinks = 0
        self.hardlinks = 0
        self.special_files = 0
        self.entry_bytes = 0
        self.maximum_entry_size = 0
        self.metadata_bytes = 0
        self._formats = set()
        self._uses_pax = False
        self._uses_gnu_longname = False
        self._uses_gnu_longlink = False
        self._global_pax: Dict[str, str] = {}
        self._pending_pax: Optional[Dict[str, str]] = None
        self._pending_longname: Optional[str] = None
        self._pending_longlink: Optional[str] = None
        self._data_remaining = 0
        self._padding_remaining = 0
        self._finished = False

    @property
    def format(self) -> str:
        if self._uses_pax:
            return "pax"
        if "gnu" in self._formats or self._uses_gnu_longname or self._uses_gnu_longlink:
            return "gnu"
        if "ustar" in self._formats:
            return "ustar"
        if "v7" in self._formats:
            return "v7"
        return "ustar"

    def _read_exact(self, size: int, label: str) -> bytes:
        output = bytearray()
        while len(output) < size:
            piece = self.reader.read(size - len(output))
            if not piece:
                _fail(TRUNCATED, "tar stream ended inside " + label)
            output.extend(piece)
            self.stream_offset += len(piece)
        return bytes(output)

    def _skip_exact(self, size: int, label: str) -> None:
        remaining = size
        while remaining:
            piece = self.reader.read(min(64 * 1024, remaining))
            if not piece:
                _fail(TRUNCATED, "tar stream ended inside " + label)
            self.stream_offset += len(piece)
            remaining -= len(piece)

    def _finish_current_data(self) -> None:
        if self._data_remaining:
            self._skip_exact(self._data_remaining, "entry data")
            self._data_remaining = 0
        if self._padding_remaining:
            self._skip_exact(self._padding_remaining, "entry padding")
            self._padding_remaining = 0

    def read_data(self, size: int = 64 * 1024) -> bytes:
        """Read at most *size* bytes from the current entry's bounded data."""

        if isinstance(size, bool) or not isinstance(size, int) or size < 1:
            _fail(MALFORMED_TAR, "read size must be a positive integer")
        if self._data_remaining == 0:
            return b""
        count = min(size, self._data_remaining, 64 * 1024)
        data = self._read_exact(count, "entry data")
        self._data_remaining -= len(data)
        if self._data_remaining == 0 and self._padding_remaining:
            self._skip_exact(self._padding_remaining, "entry padding")
            self._padding_remaining = 0
        return data

    def _read_metadata_payload(self, size: int, label: str) -> bytes:
        if size < 1:
            _fail(MALFORMED_TAR, label + " metadata block is empty")
        if size > self.policy.max_metadata_bytes:
            _fail(METADATA_LIMIT, label + " metadata block exceeds max_metadata_bytes")
        if self.metadata_bytes + size > self.policy.max_metadata_bytes:
            _fail(METADATA_LIMIT, "archive metadata exceeds max_metadata_bytes")
        self.metadata_bytes += size
        data = self._read_exact(size, label + " metadata")
        padding = _padding_size(size)
        if padding:
            self._skip_exact(padding, label + " metadata padding")
        return data

    def _handle_metadata_entry(self, typeflag: str, size: int) -> None:
        if typeflag == "x":
            data = self._read_metadata_payload(size, "PAX per-entry")
            parsed = parse_pax_block(data)
            if self._pending_pax is not None:
                _fail(PAX_CONFLICT, "multiple PAX per-entry metadata blocks apply to one member")
            self._pending_pax = parsed
            self._uses_pax = True
            return
        if typeflag == "g":
            data = self._read_metadata_payload(size, "PAX global")
            parsed = parse_pax_block(data)
            if any(key in ("path", "linkpath", "size") for key in parsed):
                _fail(PAX_CONFLICT, "PAX global metadata cannot override path, linkpath, or size")
            for key, value in parsed.items():
                old = self._global_pax.get(key)
                if old is not None and old != value:
                    _fail(PAX_CONFLICT, "conflicting PAX global metadata values for " + key)
            self._global_pax.update(parsed)
            self._uses_pax = True
            return
        if typeflag == "L":
            data = self._read_metadata_payload(size, "GNU long name")
            value = _decode_gnu_long_text(data, "GNU long name")
            if self._pending_longname is not None:
                _fail(PAX_CONFLICT, "multiple GNU long-name blocks apply to one member")
            self._pending_longname = value
            self._uses_gnu_longname = True
            self._formats.add("gnu")
            return
        if typeflag == "K":
            data = self._read_metadata_payload(size, "GNU long link")
            value = _decode_gnu_long_text(data, "GNU long link")
            if self._pending_longlink is not None:
                _fail(PAX_CONFLICT, "multiple GNU long-link blocks apply to one member")
            self._pending_longlink = value
            self._uses_gnu_longlink = True
            self._formats.add("gnu")
            return
        _fail(UNSUPPORTED_TYPEFLAG, "unsupported metadata typeflag " + repr(typeflag))

    def _parse_header(self, block: bytes, header_offset: int) -> Tuple[dict, str]:
        expected = _parse_checksum(block[148:156])
        actual = _checksum(block)
        if expected != actual:
            _fail(CHECKSUM_MISMATCH, "header checksum verification failed")

        magic = block[257:265]
        if magic == _POSIX_MAGIC:
            archive_format = "ustar"
        elif magic == _GNU_MAGIC:
            archive_format = "gnu"
        elif not any(block[257:]):
            archive_format = "v7"
        else:
            _fail(UNSUPPORTED_FORMAT, "unsupported tar header magic or version")

        type_byte = block[156]
        typeflag = "0" if type_byte == 0 else chr(type_byte)
        if typeflag not in _KIND_BY_TYPEFLAG and typeflag not in ("x", "g", "L", "K"):
            _fail(UNSUPPORTED_TYPEFLAG, "unsupported or unknown typeflag " + repr(typeflag))

        values = {
            "name": _fixed_string(block[0:100], "header name"),
            "mode": _parse_number(block[100:108], "mode"),
            "uid": _parse_number(block[108:116], "uid"),
            "gid": _parse_number(block[116:124], "gid"),
            "size": _parse_number(block[124:136], "size"),
            "mtime": _parse_number(block[136:148], "mtime"),
            "checksum": expected,
            "typeflag": typeflag,
            "linkname": _fixed_string(block[157:257], "header link name"),
            "format": archive_format,
            "prefix": "",
            "uname": "",
            "gname": "",
            "devmajor": 0,
            "devminor": 0,
        }
        if archive_format in ("ustar", "gnu"):
            values["uname"] = _fixed_string(block[265:297], "header user name")
            values["gname"] = _fixed_string(block[297:329], "header group name")
            values["devmajor"] = _parse_number(block[329:337], "device major")
            values["devminor"] = _parse_number(block[337:345], "device minor")
            values["prefix"] = _fixed_string(block[345:500], "header prefix")
        elif any(block[345:]):
            _fail(UNSUPPORTED_FORMAT, "V7 header has data in extension fields")
        return values, archive_format

    def _effective_pax(self) -> Dict[str, str]:
        effective = dict(self._global_pax)
        if self._pending_pax is not None:
            effective.update(self._pending_pax)
        return effective

    def _clear_pending_metadata(self) -> None:
        self._pending_pax = None
        self._pending_longname = None
        self._pending_longlink = None

    def _validate_regular_entry(self, values: dict, header_offset: int, index: int) -> TarEntry:
        typeflag = values["typeflag"]
        kind = _KIND_BY_TYPEFLAG[typeflag]
        entry_label = None
        effective_pax = self._effective_pax()
        uses_pax = bool(effective_pax)
        if any(key.startswith("GNU.sparse") for key in effective_pax):
            _fail(UNSUPPORTED_FORMAT, "GNU sparse PAX entries are not supported")

        raw_header_name = values["name"]
        header_name = raw_header_name
        if values["prefix"]:
            header_name = values["prefix"] + "/" + header_name
        selected_name = header_name
        if self._pending_longname is not None:
            selected_name = self._pending_longname
        if "path" in effective_pax:
            pax_path = effective_pax["path"]
            if self._pending_longname is not None and self._pending_longname != pax_path:
                _fail(PAX_CONFLICT, "PAX path conflicts with GNU long name", self._pending_longname)
            if header_name != pax_path:
                encoded_raw_name = raw_header_name.encode("utf-8")
                truncation_like = len(encoded_raw_name) == 100 and pax_path.startswith(header_name)
                if not truncation_like:
                    _fail(PAX_CONFLICT, "PAX path conflicts with the header path", pax_path)
            selected_name = pax_path

        if not selected_name:
            _fail(MALFORMED_TAR, "member path is empty")
        if typeflag != "5" and selected_name.endswith("/"):
            _fail(MALFORMED_TAR, "non-directory member path ends with a slash", selected_name)
        normalized_name, segments = validate_archive_path(selected_name, self.policy, selected_name)
        entry_label = normalized_name

        size = values["size"]
        if "size" in effective_pax:
            pax_size = _parse_pax_decimal(effective_pax["size"], "size", entry_label)
            if pax_size != size:
                _fail(PAX_CONFLICT, "PAX size conflicts with the header size", entry_label)
        if size > self.policy.max_entry_bytes:
            _fail(ENTRY_SIZE_LIMIT, "member size exceeds max_entry_bytes", entry_label)
        if kind in ("directory", "symlink", "hardlink", "character-device", "block-device", "fifo") and size != 0:
            _fail(MALFORMED_TAR, kind + " member has a non-zero size", entry_label)

        mode = values["mode"]
        if mode > 0o7777:
            _fail(MALFORMED_TAR, "mode contains non-permission bits outside the tar permission range", entry_label)
        if mode & 0o7000 and not self.policy.allow_special_mode_bits:
            _fail(MODE_BITS, "setuid, setgid, or sticky mode bits are present", entry_label)

        linkname = values["linkname"]
        if self._pending_longlink is not None:
            linkname = self._pending_longlink
        if "linkpath" in effective_pax:
            pax_link = effective_pax["linkpath"]
            if self._pending_longlink is not None and self._pending_longlink != pax_link:
                _fail(PAX_CONFLICT, "PAX linkpath conflicts with GNU long link", entry_label)
            if linkname != pax_link:
                encoded_link = linkname.encode("utf-8")
                truncation_like = len(encoded_link) == 100 and pax_link.startswith(linkname)
                if not truncation_like:
                    _fail(PAX_CONFLICT, "PAX linkpath conflicts with the header link path", entry_label)
            linkname = pax_link

        link_segments: Tuple[str, ...] = tuple()
        if kind == "symlink":
            if not self.policy.allow_symlinks:
                _fail(SYMLINK, "symlink entries are blocked by policy", entry_label)
            if not linkname:
                _fail(MALFORMED_TAR, "symlink has an empty target", entry_label)
            link_segments = resolve_symlink_target(linkname, tuple(segments[:-1]), self.policy, entry_label)
            member_path = tuple(segments)
            target_is_prefix = len(link_segments) <= len(member_path) and member_path[: len(link_segments)] == link_segments
            member_is_prefix = len(member_path) <= len(link_segments) and link_segments[: len(member_path)] == member_path
            if target_is_prefix or member_is_prefix:
                _fail(LINK_CYCLE, "symlink target is the symlink itself, an ancestor, or a descendant", entry_label)
        elif kind == "hardlink":
            if not self.policy.allow_hardlinks:
                _fail(HARDLINK, "hardlink entries are blocked by policy", entry_label)
            if not linkname:
                _fail(MALFORMED_TAR, "hardlink has an empty target", entry_label)
            link_segments = resolve_hardlink_target(linkname, self.policy, entry_label)
        elif linkname:
            _fail(MALFORMED_TAR, "non-link member has a link target", entry_label)

        if kind in ("character-device", "block-device", "fifo", "contiguous-file"):
            self.special_files += 1
            if not self.policy.allow_special_files:
                _fail(SPECIAL_FILE, kind + " entries are blocked by policy", entry_label)
        if kind not in ("character-device", "block-device") and (values["devmajor"] or values["devminor"]):
            _fail(MALFORMED_TAR, "non-device member carries device numbers", entry_label)

        data_offset = self.stream_offset
        entry = TarEntry(
            index=index,
            name=normalized_name,
            normalized_name=normalized_name,
            path_segments=tuple(segments),
            typeflag=typeflag,
            kind=kind,
            size=size,
            mode=mode,
            uid=values["uid"],
            gid=values["gid"],
            mtime=values["mtime"],
            linkname=linkname,
            link_segments=link_segments,
            format=values["format"],
            header_offset=header_offset,
            data_offset=data_offset,
            devmajor=values["devmajor"],
            devminor=values["devminor"],
            checksum=values["checksum"],
            uses_pax=uses_pax,
            uses_gnu_longname=self._pending_longname is not None,
            uses_gnu_longlink=self._pending_longlink is not None,
            pax_keys=tuple(sorted(effective_pax)),
            uname=values["uname"],
            gname=values["gname"],
        )
        return entry

    def next_entry(self) -> Optional[TarEntry]:
        """Return the next validated entry, or None after verified tar EOF."""

        if self._finished:
            return None
        self._finish_current_data()
        while True:
            header_offset = self.stream_offset
            block = self._read_exact(_BLOCK, "a member header")
            if not any(block):
                if self._pending_pax is not None or self._pending_longname is not None or self._pending_longlink is not None:
                    _fail(MALFORMED_TAR, "PAX or GNU metadata block has no following member")
                second = self._read_exact(_BLOCK, "the second EOF zero block")
                if any(second):
                    _fail(MALFORMED_TAR, "first zero block is not followed by a second zero block")
                while True:
                    trailer = self.reader.read(64 * 1024)
                    if not trailer:
                        break
                    self.stream_offset += len(trailer)
                    if self.policy.strict_eof and any(trailer):
                        _fail(EOF_GARBAGE, "non-zero bytes follow the tar EOF blocks")
                self._finished = True
                return None

            values, archive_format = self._parse_header(block, header_offset)
            typeflag = values["typeflag"]
            if typeflag in ("x", "g", "L", "K"):
                self._handle_metadata_entry(typeflag, values["size"])
                continue

            self._formats.add(archive_format)
            self.entries_seen += 1
            if self.entries_seen > self.policy.max_entries:
                _fail(ENTRY_LIMIT, "member count exceeds max_entries")
            index = self.entries_seen - 1
            entry = self._validate_regular_entry(values, header_offset, index)
            if entry.kind == "file" or entry.kind == "contiguous-file":
                self.files += 1
            elif entry.kind == "directory":
                self.directories += 1
            elif entry.kind == "symlink":
                self.symlinks += 1
            elif entry.kind == "hardlink":
                self.hardlinks += 1
            self.entry_bytes += entry.size
            self.maximum_entry_size = max(self.maximum_entry_size, entry.size)
            self._data_remaining = entry.size
            self._padding_remaining = _padding_size(entry.size)
            self._clear_pending_metadata()
            return entry


__all__ = ["TarStreamParser", "parse_pax_block"]
