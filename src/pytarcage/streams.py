"""Bounded source, compression detection, and streaming decompression."""

from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import os
import zlib
from typing import Optional

from .errors import (
    COMPRESSED_LIMIT,
    COMPRESSION_FORMAT,
    DECOMPRESSION_ERROR,
    INVALID_INPUT,
    RATIO_LIMIT,
    TRUNCATED,
    UNCOMPRESSED_LIMIT,
    TarCageError,
    TarInputError,
    TarResourceError,
    raise_typed,
)
from .models import TarPolicy

_INPUT_CHUNK = 2048
_OUTPUT_CHUNK = 64 * 1024


class _CountingReader:
    def __init__(self, raw: object, policy: TarPolicy) -> None:
        self.raw = raw
        self.policy = policy
        self.compressed_bytes = 0
        self._hasher = hashlib.sha256()

    def read(self, size: int) -> bytes:
        if size < 0:
            size = _INPUT_CHUNK
        try:
            data = self.raw.read(size)  # type: ignore[attr-defined]
        except TarInputError:
            raise
        except Exception as exc:
            raise TarInputError(INVALID_INPUT, "source stream read failed with " + exc.__class__.__name__)
        if data is None:
            raise TarInputError(INVALID_INPUT, "source stream returned None")
        try:
            if isinstance(data, memoryview):
                data = data.tobytes()
            elif isinstance(data, bytearray):
                data = bytes(data)
        except Exception as exc:
            raise TarInputError(INVALID_INPUT, "source stream byte conversion failed with " + exc.__class__.__name__)
        if not isinstance(data, bytes):
            raise TarInputError(INVALID_INPUT, "source stream must return bytes")
        if self.compressed_bytes + len(data) > self.policy.max_compressed_bytes:
            raise TarResourceError(COMPRESSED_LIMIT, "compressed input exceeds max_compressed_bytes")
        self.compressed_bytes += len(data)
        self._hasher.update(data)
        return data

    @property
    def digest(self) -> str:
        return self._hasher.hexdigest()

    def close(self) -> None:
        try:
            close = getattr(self.raw, "close", None)
        except Exception as exc:
            raise TarInputError(INVALID_INPUT, "source stream close inspection failed with " + exc.__class__.__name__)
        if close is not None:
            try:
                close()
            except Exception as exc:
                raise TarInputError(INVALID_INPUT, "source stream close failed with " + exc.__class__.__name__)


class _PrependReader:
    def __init__(self, prefix: bytes, rest: _CountingReader) -> None:
        self._prefix = bytearray(prefix)
        self._rest = rest

    def read(self, size: int) -> bytes:
        if size <= 0:
            return b""
        if self._prefix:
            count = min(size, len(self._prefix))
            output = bytes(self._prefix[:count])
            del self._prefix[:count]
            return output
        return self._rest.read(size)


class BoundedTarReader:
    """Tar byte reader with byte, allocation, and compression-ratio caps."""

    def __init__(self, raw: object, policy: TarPolicy) -> None:
        self.policy = policy
        self._counting = _CountingReader(raw, policy)
        prefix = self._counting.read(8)
        self.compression = detect_compression(prefix)
        self._base = _PrependReader(prefix, self._counting)
        self.uncompressed_bytes = 0
        self._output = bytearray()
        self._output_eof = False
        self._input_eof = False
        self._checked_trailing = False
        self._decoder = None
        if self.compression == "gzip":
            self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self.compression == "bzip2":
            self._decoder = bz2.BZ2Decompressor()
        elif self.compression == "xz":
            self._decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)

    @property
    def compressed_bytes(self) -> int:
        return self._counting.compressed_bytes

    @property
    def digest(self) -> str:
        return self._counting.digest

    @property
    def eof(self) -> bool:
        return self._output_eof and not self._output

    def close(self) -> None:
        self._counting.close()

    def _note_output(self, data: bytes) -> None:
        if not data:
            return
        if self.uncompressed_bytes + len(data) > self.policy.max_uncompressed_bytes:
            raise TarResourceError(UNCOMPRESSED_LIMIT, "decompressed tar stream exceeds max_uncompressed_bytes")
        self.uncompressed_bytes += len(data)
        if self.compression != "none" and self.compressed_bytes:
            ratio = float(self.uncompressed_bytes) / float(self.compressed_bytes)
            if ratio > self.policy.max_compression_ratio:
                raise TarResourceError(RATIO_LIMIT, "compression ratio exceeds max_compression_ratio")

    def _reject_trailing_compressed_data(self) -> None:
        if self._checked_trailing:
            return
        self._checked_trailing = True
        extra = self._base.read(1)
        if extra:
            raise_tar_compression_trailing()

    def _produce_plain(self) -> bytes:
        if self._input_eof:
            self._output_eof = True
            return b""
        data = self._base.read(_INPUT_CHUNK)
        if data == b"":
            self._input_eof = True
            self._output_eof = True
            return b""
        self._note_output(data)
        return data

    def _finish_decoder_if_needed(self, decoder: object, output: bytes) -> None:
        if not getattr(decoder, "eof", False):
            return
        unused = getattr(decoder, "unused_data", b"")
        if unused:
            raise_tar_compression_trailing()
        self._reject_trailing_compressed_data()
        self._output_eof = True

    def _produce_gzip(self) -> bytes:
        decoder = self._decoder
        if decoder is None or self._output_eof:
            return b""
        remaining = self.policy.max_uncompressed_bytes - self.uncompressed_bytes
        max_output = min(_OUTPUT_CHUNK, remaining + 1)
        if max_output < 1:
            max_output = 1
        if decoder.unconsumed_tail:
            data = decoder.unconsumed_tail
        elif not self._input_eof:
            data = self._base.read(_INPUT_CHUNK)
            if data == b"":
                self._input_eof = True
        else:
            data = b""
        try:
            output = decoder.decompress(data, max_output)
        except zlib.error as exc:
            raise_tar_decompression(exc)
        if self._input_eof and not decoder.eof and not output and not decoder.unconsumed_tail:
            raise_tar_truncated_compression()
        self._note_output(output)
        self._finish_decoder_if_needed(decoder, output)
        return output

    def _produce_bzip_or_xz(self) -> bytes:
        decoder = self._decoder
        if decoder is None or self._output_eof:
            return b""
        remaining = self.policy.max_uncompressed_bytes - self.uncompressed_bytes
        max_output = min(_OUTPUT_CHUNK, remaining + 1)
        if max_output < 1:
            max_output = 1
        if getattr(decoder, "needs_input", True):
            if self._input_eof:
                data = b""
            else:
                data = self._base.read(_INPUT_CHUNK)
                if data == b"":
                    self._input_eof = True
        else:
            data = b""
        try:
            output = decoder.decompress(data, max_length=max_output)
        except (EOFError, OSError, lzma.LZMAError) as exc:
            raise_tar_decompression(exc)
        if self._input_eof and not decoder.eof and not output and getattr(decoder, "needs_input", True):
            raise_tar_truncated_compression()
        self._note_output(output)
        self._finish_decoder_if_needed(decoder, output)
        return output

    def _produce(self) -> bytes:
        if self.compression == "none":
            return self._produce_plain()
        if self.compression == "gzip":
            return self._produce_gzip()
        return self._produce_bzip_or_xz()

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size is None or size < 0:
            pieces = []
            while True:
                piece = self.read(_OUTPUT_CHUNK)
                if not piece:
                    break
                pieces.append(piece)
            return b"".join(pieces)
        while len(self._output) < size and not self._output_eof:
            piece = self._produce()
            if piece:
                self._output.extend(piece)
            elif self._output_eof:
                break
        count = min(size, len(self._output))
        result = bytes(self._output[:count])
        del self._output[:count]
        return result

    def drain(self) -> None:
        while self.read(_OUTPUT_CHUNK):
            pass

    def compression_ratio(self) -> float:
        if self.compression == "none":
            return 1.0
        if self.compressed_bytes == 0:
            return 1.0
        return float(self.uncompressed_bytes) / float(self.compressed_bytes)


def raise_tar_compression_trailing() -> None:
    raise_typed(COMPRESSION_FORMAT, "compressed stream has trailing or concatenated data")


def raise_tar_truncated_compression() -> None:
    raise_typed(TRUNCATED, "compressed stream ended before its terminator")


def raise_tar_decompression(exc: object) -> None:
    raise_typed(DECOMPRESSION_ERROR, "compressed stream is corrupt or unsupported: " + exc.__class__.__name__)


def detect_compression(prefix: bytes) -> str:
    if len(prefix) >= 2 and prefix[0] == 0x1F and prefix[1] == 0x8B:
        return "gzip"
    if len(prefix) >= 4 and prefix[:3] == b"BZh" and prefix[3] in b"123456789":
        return "bzip2"
    if len(prefix) >= 6 and prefix[:6] == b"\xfd7zXZ\x00":
        return "xz"
    return "none"


class _BytesSourceFactory:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def open(self) -> io.BytesIO:
        return io.BytesIO(self._data)


class _PathSourceFactory:
    def __init__(self, path: str) -> None:
        self.path = path

    def open(self) -> object:
        try:
            return open(self.path, "rb", buffering=0)
        except (OSError, ValueError):
            raise TarInputError(INVALID_INPUT, "could not open tar source file")


def _coerce_path_text(value: object) -> str:
    try:
        path = os.fspath(value)
    except Exception as exc:
        raise TarInputError(INVALID_INPUT, "tar source path conversion failed with " + exc.__class__.__name__)
    if not isinstance(path, str) or path == "":
        raise TarInputError(INVALID_INPUT, "tar source path must be non-empty text")
    return path


def _byte_length(value: object) -> int:
    if isinstance(value, memoryview):
        return int(value.nbytes)
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    raise TarInputError(INVALID_INPUT, "tar input must be bytes, a path, or a binary stream")


def _copy_capped(value: object, policy: TarPolicy) -> bytes:
    try:
        length = _byte_length(value)
    except TarInputError:
        raise
    except Exception as exc:
        raise TarInputError(INVALID_INPUT, "input length inspection failed with " + exc.__class__.__name__)
    if length > policy.max_compressed_bytes:
        raise TarResourceError(COMPRESSED_LIMIT, "input object exceeds max_compressed_bytes before copying")
    if isinstance(value, bytes):
        return value
    try:
        return bytes(value)  # type: ignore[arg-type]
    except Exception as exc:
        raise TarInputError(INVALID_INPUT, "input byte conversion failed with " + exc.__class__.__name__)


def _read_stream_capped(stream: object, policy: TarPolicy) -> bytes:
    pieces = []
    total = 0

    def read_piece(size: int) -> object:
        try:
            return stream.read(size)  # type: ignore[attr-defined]
        except TarCageError:
            raise
        except Exception as exc:
            raise TarInputError(INVALID_INPUT, "source stream read failed with " + exc.__class__.__name__)

    def coerce_piece(chunk: object) -> bytes:
        if chunk is None:
            raise TarInputError(INVALID_INPUT, "source stream returned None")
        try:
            if isinstance(chunk, memoryview):
                if total + chunk.nbytes > policy.max_compressed_bytes:
                    raise TarResourceError(COMPRESSED_LIMIT, "source stream exceeds max_compressed_bytes")
                chunk = chunk.tobytes()
            elif isinstance(chunk, bytearray):
                if total + len(chunk) > policy.max_compressed_bytes:
                    raise TarResourceError(COMPRESSED_LIMIT, "source stream exceeds max_compressed_bytes")
                chunk = bytes(chunk)
        except TarCageError:
            raise
        except Exception as exc:
            raise TarInputError(INVALID_INPUT, "source stream byte conversion failed with " + exc.__class__.__name__)
        if not isinstance(chunk, bytes):
            raise TarInputError(INVALID_INPUT, "source stream must return bytes")
        if total + len(chunk) > policy.max_compressed_bytes:
            raise TarResourceError(COMPRESSED_LIMIT, "source stream exceeds max_compressed_bytes")
        return chunk

    while True:
        remaining = policy.max_compressed_bytes - total
        if remaining == 0:
            probe = coerce_piece(read_piece(1))
            if probe:
                raise TarResourceError(COMPRESSED_LIMIT, "source stream exceeds max_compressed_bytes")
            break
        chunk = coerce_piece(read_piece(min(_OUTPUT_CHUNK, remaining + 1)))
        if not chunk:
            break
        pieces.append(chunk)
        total += len(chunk)
    return b"".join(pieces)


def read_path_snapshot(source: object, policy: TarPolicy) -> bytes:
    """Read one capped immutable snapshot of a filesystem path source."""

    path = _coerce_path_text(source)
    raw = _PathSourceFactory(path).open()
    try:
        return _read_stream_capped(raw, policy)
    finally:
        try:
            raw.close()
        except Exception:
            pass


def make_source_factory(source: object, policy: TarPolicy) -> object:
    """Return a reusable source factory without copying above policy caps."""

    if isinstance(source, (bytes, bytearray, memoryview)):
        return _BytesSourceFactory(_copy_capped(source, policy))
    if isinstance(source, (str, os.PathLike)):
        return _PathSourceFactory(_coerce_path_text(source))
    try:
        read = getattr(source, "read", None)
    except Exception as exc:
        raise TarInputError(INVALID_INPUT, "tar source inspection failed with " + exc.__class__.__name__)
    if read is not None:
        if not callable(read):
            raise TarInputError(INVALID_INPUT, "tar source read attribute is not callable")
        return _BytesSourceFactory(_read_stream_capped(source, policy))
    raise TarInputError(INVALID_INPUT, "tar input must be bytes, a path, or a binary stream")


def open_bounded_reader(factory: object, policy: TarPolicy) -> BoundedTarReader:
    raw = factory.open()  # type: ignore[attr-defined]
    try:
        return BoundedTarReader(raw, policy)
    except Exception:
        close = getattr(raw, "close", None)
        if close is not None:
            close()
        raise


__all__ = ["BoundedTarReader", "detect_compression", "make_source_factory", "open_bounded_reader"]
