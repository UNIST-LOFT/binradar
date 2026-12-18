"""Physical BRCH storage; identities always name the uncompressed wire bytes."""
from pathlib import Path
import os
import zlib

_MIN_CAPTURE_COMPRESSION = 4 * 1024
MAX_COMPRESSED_CAPTURE_BYTES = 64 * 1024 * 1024


def encode_capture_bytes(raw: bytes) -> tuple[str, bytes]:
    """Compress large captures only when doing so saves space."""
    if _MIN_CAPTURE_COMPRESSION <= len(raw) <= MAX_COMPRESSED_CAPTURE_BYTES:
        encoded = zlib.compress(raw, level=1)
        if len(encoded) < len(raw):
            return ".brch.zlib", encoded
    return ".brch", raw


def decompress_capture_bytes(data: bytes) -> bytes:
    """Accept exactly one complete, size-bounded zlib stream."""
    if len(data) > MAX_COMPRESSED_CAPTURE_BYTES:
        raise ValueError("compressed-capture-too-large")
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(data, MAX_COMPRESSED_CAPTURE_BYTES + 1)
    except zlib.error as exc:
        raise ValueError("invalid-compressed-capture") from exc
    if len(raw) > MAX_COMPRESSED_CAPTURE_BYTES:
        raise ValueError("compressed-capture-too-large")
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("invalid-compressed-capture")
    return raw


def read_capture_bytes(path: Path) -> bytes:
    """Read raw or explicitly suffixed zlib BRCH, without guessing a codec."""
    if not path.name.endswith(".brch.zlib"):
        return path.read_bytes()
    return decompress_capture_bytes(read_compressed_capture(path))


def read_compressed_capture(path: Path) -> bytes:
    """Read one encoded file with the same size bound as the decoder."""
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > MAX_COMPRESSED_CAPTURE_BYTES:
            raise ValueError("compressed-capture-too-large")
        data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError("invalid-compressed-capture")
    return data
