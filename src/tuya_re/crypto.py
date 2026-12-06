"""Key derivation and primitives for the Tuya BLE protocol."""

import hashlib
import zlib

# pycryptodome, not the abandoned pycrypto (same import namespace)
from Crypto.Cipher import AES  # nosec B413
from Crypto.Util.Padding import pad as _pad  # nosec B413
from Crypto.Util.Padding import unpad


def crc16(data: bytes) -> int:
    """CRC-16, init 0xFFFF, reflected poly 0xA001 (Tuya BLE frame check)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            tmp = crc & 1
            crc >>= 1
            if tmp:
                crc ^= 0xA001
    return crc


def login_key(local_key: str) -> bytes:
    """Pre-session key: MD5 of the first 6 chars of the cloud local_key."""
    return hashlib.md5(
        local_key[:6].encode(),  # nosemgrep
        usedforsecurity=False,
    ).digest()


def session_key(local_key: str, srand: bytes) -> bytes:
    """Session key derived from srand in the device-info response."""
    return hashlib.md5(
        local_key[:6].encode() + srand,  # nosemgrep
        usedforsecurity=False,
    ).digest()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


def aes_ecb_encrypt(key: bytes, data: bytes, pad: bool = True) -> bytes:
    if pad:
        data = _pad(data, 16)
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    return unpad(AES.new(key, AES.MODE_ECB).decrypt(data), 16)


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF
