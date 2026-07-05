"""Tuya BLE frame building/parsing and GATT chunking."""

import secrets
from struct import pack, unpack

from . import crypto
from .const import GATT_MTU


class FrameError(Exception):
    """Malformed, truncated, or CRC-failing frame data."""


def pack_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        cur = value & 0x7F
        value >>= 7
        if value:
            cur |= 0x80
        out.append(cur)
        if not value:
            return bytes(out)


def unpack_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    for offset in range(4):
        if pos + offset >= len(data):
            raise FrameError("truncated varint")
        cur = data[pos + offset]
        result |= (cur & 0x7F) << (offset * 7)
        if not cur & 0x80:
            return result, pos + offset + 1
    raise FrameError("varint too long")


def build_frame(seq_num: int, response_to: int, code: int, payload: bytes) -> bytes:
    raw = bytearray(pack(">IIHH", seq_num, response_to, int(code), len(payload)))
    raw += payload
    raw += pack(">H", crypto.crc16(raw))
    while len(raw) % 16:
        raw += b"\x00"
    return bytes(raw)


def parse_frame(frame: bytes) -> tuple[int, int, int, bytes]:
    if len(frame) < 14:
        raise FrameError("frame too short")
    seq_num, response_to, code, length = unpack(">IIHH", frame[:12])
    end = 12 + length
    if len(frame) < end + 2:
        raise FrameError("frame shorter than declared payload")
    (frame_crc,) = unpack(">H", frame[end : end + 2])
    if crypto.crc16(frame[:end]) != frame_crc:
        raise FrameError("CRC mismatch")
    return seq_num, response_to, code, frame[12:end]


def encrypt_frame(
    frame: bytes, key: bytes, security_flag: int, iv: bytes | None = None
) -> bytes:
    iv = secrets.token_bytes(16) if iv is None else iv
    return bytes([security_flag]) + iv + crypto.aes_cbc_encrypt(key, iv, frame)


def decrypt_frame(blob: bytes, key_for_flag) -> bytes:
    if len(blob) < 17:
        raise FrameError("encrypted blob too short")
    key = key_for_flag(blob[0])
    if key is None:
        raise FrameError(f"no key for security flag {blob[0]:#x}")
    return crypto.aes_cbc_decrypt(key, blob[1:17], blob[17:])


def split_packets(blob: bytes, protocol_version: int = 3) -> list[bytes]:
    chunks: list[bytes] = []
    packet_num = 0
    pos = 0
    while pos < len(blob):
        chunk = bytearray(pack_varint(packet_num))
        if packet_num == 0:
            chunk += pack_varint(len(blob))
            chunk += bytes([protocol_version << 4])
        part = blob[pos : pos + GATT_MTU - len(chunk)]
        chunk += part
        chunks.append(bytes(chunk))
        pos += len(part)
        packet_num += 1
    return chunks


class Reassembler:
    """Rebuilds the encrypted blob from notification chunks."""

    def __init__(self) -> None:
        self._reset()

    def _reset(self) -> None:
        self._buffer = bytearray()
        self._expected_num = 0
        self._expected_len = 0

    def feed(self, data: bytes) -> bytes | None:
        packet_num, pos = unpack_varint(data, 0)
        if packet_num == 0:
            self._reset()
            self._expected_len, pos = unpack_varint(data, pos)
            pos += 1  # version byte
        elif packet_num != self._expected_num:
            self._reset()
            return None
        self._buffer += data[pos:]
        self._expected_num = packet_num + 1
        if len(self._buffer) >= self._expected_len:
            blob = bytes(self._buffer[: self._expected_len])
            self._reset()
            return blob
        return None
