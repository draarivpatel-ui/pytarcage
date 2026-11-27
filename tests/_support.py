"""Small independent tar fixture builders for the pytarcage test suite."""

from __future__ import annotations

import unittest

from pytarcage import inspect_tar

BLOCK = 512
POSIX_MAGIC = b"ustar\x0000"
GNU_MAGIC = b"ustar  \x00"


def number_field(value: int, length: int) -> bytes:
    if value < 0:
        raise ValueError("negative fixture number")
    if value < 8 ** (length - 1):
        return ("%0*o" % (length - 1, value)).encode("ascii") + b"\x00"
    body = value.to_bytes(length - 1, "big")
    return b"\x80" + body


def raw_number_field(value: int, length: int) -> bytes:
    return ("%0*o" % (length - 1, value)).encode("ascii") + b"\x00"


def string_field(value, length: int) -> bytes:
    if isinstance(value, str):
        data = value.encode("utf-8")
    else:
        data = value
    if len(data) > length:
        raise ValueError("string fixture is too long")
    return data + b"\x00" * (length - len(data))


def fix_checksum(block: bytearray) -> bytearray:
    block[148:156] = b"        "
    total = sum(block)
    block[148:156] = ("%06o" % total).encode("ascii") + b"\x00 "
    return block


def make_header(
    name="file.txt",
    *,
    size=0,
    typeflag="0",
    mode=0o644,
    uid=0,
    gid=0,
    mtime=0,
    linkname="",
    archive_format="ustar",
    prefix="",
    uname="",
    gname="",
    devmajor=0,
    devminor=0,
    checksum=True,
) -> bytes:
    block = bytearray(512)
    block[0:100] = string_field(name, 100)
    block[100:108] = number_field(mode, 8)
    block[108:116] = number_field(uid, 8)
    block[116:124] = number_field(gid, 8)
    block[124:136] = number_field(size, 12)
    block[136:148] = number_field(mtime, 12)
    if isinstance(typeflag, int):
        block[156] = typeflag
    else:
        block[156] = ord(typeflag) if typeflag else 0
    block[157:257] = string_field(linkname, 100)
    if archive_format == "ustar":
        block[257:265] = POSIX_MAGIC
    elif archive_format == "gnu":
        block[257:265] = GNU_MAGIC
    elif archive_format == "v7":
        pass
    else:
        raise ValueError("unknown fixture format")
    if archive_format in ("ustar", "gnu"):
        block[265:297] = string_field(uname, 32)
        block[297:329] = string_field(gname, 32)
        block[329:337] = number_field(devmajor, 8)
        block[337:345] = number_field(devminor, 8)
        block[345:500] = string_field(prefix, 155)
    if checksum:
        fix_checksum(block)
    return bytes(block)


def pad512(data: bytes) -> bytes:
    remainder = len(data) % BLOCK
    if remainder == 0:
        return data
    return data + b"\x00" * (BLOCK - remainder)


def make_entry(
    name="file.txt",
    data=b"",
    *,
    typeflag="0",
    archive_format="ustar",
    **header_options,
) -> bytes:
    header = make_header(
        name,
        size=len(data),
        typeflag=typeflag,
        archive_format=archive_format,
        **header_options,
    )
    return header + pad512(data)


def make_tar(parts, *, eof=True, trailer=b"") -> bytes:
    output = b"".join(parts)
    if eof:
        output += b"\x00" * 1024
    return output + trailer


def simple_file_tar(name="file.txt", data=b"hello", **options) -> bytes:
    return make_tar([make_entry(name, data, **options)])


def pax_record(key: str, value: str) -> bytes:
    key_b = key.encode("ascii")
    value_b = value.encode("utf-8")
    digits = 1
    while True:
        length = digits + 1 + len(key_b) + 1 + len(value_b) + 1
        width = len(str(length))
        if width == digits:
            return str(length).encode("ascii") + b" " + key_b + b"=" + value_b + b"\n"
        digits = width


def pax_block(records) -> bytes:
    return b"".join(pax_record(key, value) for key, value in records)


def pax_metadata_entry(records, *, name="./PaxHeader") -> bytes:
    data = pax_block(records)
    return make_entry(name, data, typeflag="x", mode=0o644)


def gnu_metadata_entry(typeflag: str, text: str) -> bytes:
    data = text.encode("utf-8") + b"\x00"
    name = "./LongName" if typeflag == "L" else "./LongLink"
    return make_entry(name, data, typeflag=typeflag, archive_format="gnu")


def mutate(data: bytes, offset: int, value) -> bytes:
    block = bytearray(data)
    if isinstance(value, int):
        block[offset] = value
    else:
        block[offset : offset + len(value)] = value
    return bytes(block)


def mutate_first_header(data: bytes, offset: int, value) -> bytes:
    block = bytearray(data[:512])
    if isinstance(value, int):
        block[offset] = value
    else:
        block[offset : offset + len(value)] = value
    fix_checksum(block)
    return bytes(block) + data[512:]


def refix_first_header_checksum(data: bytes) -> bytes:
    block = bytearray(data[:512])
    fix_checksum(block)
    return bytes(block) + data[512:]


class TarCageTestCase(unittest.TestCase):
    def assertHasFinding(self, data: bytes, code: str, **options) -> object:
        report = inspect_tar(data, **options)
        self.assertFalse(report.safe, "archive unexpectedly passed inspection")
        codes = [finding.code for finding in report.findings]
        self.assertIn(code, codes, "expected {} in {}".format(code, codes))
        return report

    def assertSafe(self, data: bytes, **options) -> object:
        report = inspect_tar(data, **options)
        self.assertEqual([], [finding.to_dict() for finding in report.findings])
        self.assertTrue(report.safe)
        return report
