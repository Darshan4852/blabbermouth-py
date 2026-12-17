"""Reads the client-to-server half of a WebSocket connection and hands each
complete message to a callback, so messages can be scanned like request
bodies. It only observes: bytes are forwarded elsewhere, untouched."""

from __future__ import annotations

from typing import Callable, List, Optional


def unmask(data: bytes, mask: bytes, pos: int = 0) -> bytes:
    if not data:
        return b""
    rotated = mask[pos:] + mask[:pos]
    key = (rotated * (len(data) // 4 + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(len(data), "big")


class WsFrameReader:
    def __init__(self, on_message: Callable[[bytes], None], max_message: int = 1024 * 1024,
                 budget: int = 64 * 1024 * 1024) -> None:
        self.on_message = on_message
        self.max_message = max_message
        self.budget = budget  # total bytes we are willing to collect on one connection
        self.head: Optional[bytes] = None  # a frame header split across chunks
        self.remaining = 0
        self.mask: Optional[bytes] = None
        self.mask_pos = 0
        self.fin = True
        self.control = False
        self.collecting = False
        self.parts: List[bytes] = []
        self.size = 0

    def push(self, chunk: bytes) -> None:
        data = self.head + chunk if self.head else bytes(chunk)
        self.head = None
        offset = 0
        while offset < len(data):
            if self.remaining > 0:
                n = min(self.remaining, len(data) - offset)
                if self.collecting and not self.control:
                    part = data[offset:offset + n]
                    if self.mask:
                        part = unmask(part, self.mask, self.mask_pos)
                    self.parts.append(part)
                    self.size += n
                self.mask_pos = (self.mask_pos + n) & 3
                self.remaining -= n
                offset += n
                if self.remaining == 0:
                    self._frame_done()
                continue

            available = len(data) - offset
            if available < 2:
                break
            b0, b1 = data[offset], data[offset + 1]
            masked = (b1 & 0x80) != 0
            len7 = b1 & 0x7F
            header_size = 2 + (2 if len7 == 126 else 8 if len7 == 127 else 0) + (4 if masked else 0)
            if available < header_size:
                break
            length = len7
            at = offset + 2
            if len7 == 126:
                length = int.from_bytes(data[at:at + 2], "big")
                at += 2
            elif len7 == 127:
                length = int.from_bytes(data[at:at + 8], "big")
                at += 8
            self.mask = data[at:at + 4] if masked else None
            self.mask_pos = 0
            offset += header_size

            opcode = b0 & 0x0F
            self.fin = (b0 & 0x80) != 0
            self.control = opcode >= 8
            if opcode in (1, 2):
                # A new message. Compressed messages (RSV1) are not readable.
                compressed = (b0 & 0x40) != 0
                self.parts = []
                self.size = 0
                self.collecting = not compressed and self.budget > 0
            if self.collecting and self.size + length > self.max_message:
                self.collecting = False
            self.remaining = length
            if length == 0:
                self._frame_done()
        if offset < len(data):
            self.head = data[offset:]

    def _frame_done(self) -> None:
        if self.control or not self.fin:
            return
        if self.parts:
            message = self.parts[0] if len(self.parts) == 1 else b"".join(self.parts)
            self.budget -= len(message)
            self.parts = []
            self.size = 0
            self.on_message(message)


def encode_frame(payload: bytes, opcode: int = 1, fin: bool = True, mask: bytes = b"\x01\x02\x03\x04") -> bytes:
    """One client-to-server frame (masked, as the protocol requires). Used by the
    tests to speak WebSocket without a dependency."""
    body = bytes(payload)
    header = bytearray([(0x80 if fin else 0) | opcode])
    if len(body) < 126:
        header.append(0x80 | len(body))
    elif len(body) < 65536:
        header += bytes([0x80 | 126, len(body) >> 8, len(body) & 0xFF])
    else:
        header.append(0x80 | 127)
        header += len(body).to_bytes(8, "big")
    return bytes(header) + mask + unmask(body, mask)
