"""Tuya LAN 0x55AA message framing and v3.3/v3.4 payload codec."""

import hashlib
import hmac as _hmac
import json
import struct
from dataclasses import dataclass

from . import crypto
from .const import (
    HEADERLESS_CMDS,
    PREFIX_55AA,
    SUFFIX_55AA,
    VERSION_HEADER_33,
    LanCommand,
)


class LanFrameError(Exception):
    """Raised on malformed or corrupt LAN frames."""


@dataclass(frozen=True)
class LanMessage:
    seqno: int
    command: int
    retcode: int | None
    payload: bytes


def pack_frame(
    seqno: int,
    command: LanCommand,
    body: bytes,
    retcode: int | None = None,
    hmac_key: bytes | None = None,
) -> bytes:
    """Build a complete 0x55AA framed packet.

    Wire layout (CRC32 mode):
        4B prefix | 4B seqno | 4B command | 4B length
        [payload]
        4B crc32 | 4B suffix
    where length = len(payload) + 8  (covers crc + suffix)

    Wire layout (HMAC mode, hmac_key provided):
        4B prefix | 4B seqno | 4B command | 4B length
        [payload]
        32B hmac-sha256 | 4B suffix
    where length = len(payload) + 36  (covers hmac + suffix)

    payload = [optional 4B retcode] + body
    """
    payload = (struct.pack(">I", retcode) if retcode is not None else b"") + body
    if hmac_key is not None:
        length = len(payload) + 36  # +32 hmac +4 suffix
        header = struct.pack(">4I", PREFIX_55AA, seqno, int(command), length)
        mac = _hmac.new(hmac_key, header + payload, hashlib.sha256).digest()
        return header + payload + mac + struct.pack(">I", SUFFIX_55AA)
    else:
        length = len(payload) + 8  # +4 crc +4 suffix
        header = struct.pack(">4I", PREFIX_55AA, seqno, int(command), length)
        crc = crypto.crc32(header + payload)
        return header + payload + struct.pack(">2I", crc, SUFFIX_55AA)


def unpack_frame(frame: bytes, hmac_key: bytes | None = None) -> LanMessage:
    """Parse and validate a 0x55AA framed packet into a LanMessage.

    Retcode heuristic: device replies carry a >I retcode right after the header.
    Our outgoing frames don't.  Encrypted bodies and the VERSION_HEADER_33 both
    start with a u32 >= 0x10000 (the first bytes "3.3\\x00" give 0x332e3300),
    while real retcodes are small values (0, 1, ...).  If the first 4 bytes of
    the body decode to a u32 < 0x10000, treat them as the retcode.
    """
    if len(frame) < 16:
        raise LanFrameError("frame too short for header")

    prefix, seqno, command, length = struct.unpack(">4I", frame[:16])
    if prefix != PREFIX_55AA:
        raise LanFrameError(f"bad prefix: {prefix:#010x}")

    end = 16 + length
    if len(frame) < end:
        raise LanFrameError("truncated frame")

    if hmac_key is not None:
        # HMAC mode: 32B mac + 4B suffix = 36B tail
        tail = 36
        payload_end = end - tail
        mac_received = frame[payload_end : end - 4]
        suffix = struct.unpack(">I", frame[end - 4 : end])[0]
        if suffix != SUFFIX_55AA:
            raise LanFrameError(f"bad suffix: {suffix:#010x}")
        mac_expected = _hmac.new(
            hmac_key, frame[:16] + frame[16:payload_end], hashlib.sha256
        ).digest()
        if not _hmac.compare_digest(mac_received, mac_expected):
            raise LanFrameError("hmac mismatch")
        rest = frame[16:payload_end]
    else:
        crc_data = frame[: end - 8]
        crc, suffix = struct.unpack(">2I", frame[end - 8 : end])
        if crc != crypto.crc32(crc_data):
            raise LanFrameError("crc mismatch")
        if suffix != SUFFIX_55AA:
            raise LanFrameError(f"bad suffix: {suffix:#010x}")
        rest = frame[16 : end - 8]

    # Retcode heuristic (see docstring)
    retcode: int | None = None
    if len(rest) >= 4:
        candidate = struct.unpack(">I", rest[:4])[0]
        if candidate < 0x10000:
            retcode = candidate
            rest = rest[4:]

    return LanMessage(seqno=seqno, command=command, retcode=retcode, payload=rest)


def derive_session_key_v34(
    real_key: bytes, local_nonce: bytes, remote_nonce: bytes
) -> bytes:
    """Derive the v3.4 session key from real_key, local_nonce, and remote_nonce."""
    xor = bytes(a ^ b for a, b in zip(local_nonce, remote_nonce))
    return crypto.aes_ecb_encrypt(real_key, xor, pad=False)


def encode_command(
    key: bytes, command: LanCommand, payload_dict: dict, version: str = "3.3"
) -> bytes:
    """JSON-encode *payload_dict*, AES-ECB encrypt, with version-appropriate framing."""
    raw = json.dumps(payload_dict, separators=(",", ":")).encode()
    if version in ("3.4", "3.5"):
        if command not in HEADERLESS_CMDS:
            raw = version.encode()[:3] + b"\x00" * 12 + raw
        return crypto.aes_ecb_encrypt(key, raw)
    else:
        enc = crypto.aes_ecb_encrypt(key, raw)
        if command not in HEADERLESS_CMDS:
            enc = VERSION_HEADER_33 + enc
        return enc


def decode_payload(key: bytes, payload: bytes, version: str = "3.3") -> dict:
    """Decrypt and JSON-decode a payload. Returns {} for empty payloads."""
    if not payload:
        return {}
    if version in ("3.4", "3.5"):
        dec = crypto.aes_ecb_decrypt(key, payload)
        if dec[:3] in (b"3.1", b"3.2", b"3.3", b"3.4", b"3.5"):
            dec = dec[15:]
        try:
            return json.loads(dec)
        except (ValueError, UnicodeDecodeError) as e:
            raise LanFrameError(f"json decode error: {e}") from e
    else:
        return decode_v33_payload(key, payload)


def encode_v33_command(key: bytes, command: LanCommand, payload_dict: dict) -> bytes:
    """JSON-encode *payload_dict*, AES-ECB encrypt, and optionally prepend the
    v3.3 version header (15 bytes) for commands that aren't headerless."""
    return encode_command(key, command, payload_dict, version="3.3")


def decode_v33_payload(key: bytes, payload: bytes) -> dict:
    """Decrypt and JSON-decode a v3.3 payload.  Returns {} for empty payloads."""
    if not payload:
        return {}
    if payload.startswith(b"3.3"):
        payload = payload[15:]
    try:
        return json.loads(crypto.aes_ecb_decrypt(key, payload))
    except (ValueError, KeyError, Exception) as e:
        raise LanFrameError(f"decode failed: {e}") from e
