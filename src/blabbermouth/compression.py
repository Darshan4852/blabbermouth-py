"""Content-Encoding codecs. gzip and deflate come with Python; brotli and zstd
are used when a module for them is installed (``pip install blabbermouth[full]``,
or Python 3.14's compression.zstd)."""

from __future__ import annotations

import gzip
import io
import zlib
from typing import Optional

try:  # pragma: no cover - depends on what is installed
    import brotli as _brotli  # type: ignore
except Exception:  # noqa: BLE001
    try:
        import brotlicffi as _brotli  # type: ignore
    except Exception:  # noqa: BLE001
        _brotli = None

try:  # pragma: no cover
    from compression import zstd as _zstd_std  # type: ignore  # Python 3.14+
except Exception:  # noqa: BLE001
    _zstd_std = None
try:  # pragma: no cover
    import zstandard as _zstandard  # type: ignore
except Exception:  # noqa: BLE001
    _zstandard = None

HAS_BROTLI = _brotli is not None
HAS_ZSTD = _zstd_std is not None or _zstandard is not None


def inflate(data: bytes, wbits: int, limit: int) -> Optional[bytes]:
    """Decompress as much as there is (truncated input is fine), at most ``limit`` bytes."""
    try:
        d = zlib.decompressobj(wbits)
        return d.decompress(data, limit)
    except zlib.error:
        return None


def brotli_decompress(data: bytes, limit: int) -> Optional[bytes]:
    if _brotli is None:
        return None
    try:
        out = _brotli.Decompressor().process(data)
    except Exception:  # noqa: BLE001
        try:
            out = _brotli.decompress(data)
        except Exception:  # noqa: BLE001
            return None
    return out[:limit]


def zstd_decompress(data: bytes, limit: int) -> Optional[bytes]:
    if _zstd_std is not None:
        try:
            d = _zstd_std.ZstdDecompressor()
            return d.decompress(data, max_length=limit)
        except Exception:  # noqa: BLE001
            return None
    if _zstandard is not None:
        try:
            reader = _zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data), read_across_frames=True)
            out = bytearray()
            while len(out) < limit:
                try:
                    chunk = reader.read(min(65536, limit - len(out)))
                except _zstandard.ZstdError:
                    break
                if not chunk:
                    break
                out += chunk
            return bytes(out) if out or not data else None
        except Exception:  # noqa: BLE001
            return None
    return None


def compress(data: bytes, encoding: str) -> bytes:
    if encoding == "gzip":
        return gzip.compress(data)
    if encoding == "deflate":
        return zlib.compress(data)
    if encoding == "br" and _brotli is not None:
        return _brotli.compress(data)
    if encoding == "zstd":
        if _zstd_std is not None:
            return _zstd_std.compress(data)
        if _zstandard is not None:
            return _zstandard.ZstdCompressor().compress(data)
    return data
