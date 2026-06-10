"""
Tuya BLE cryptography — verified against Olight2.apk.

Frame encryption (com.thingclips.sdk.bluetooth.bbqqpqb.pdqppqb):
    AES-128-CBC, NoPadding (the frame is zero-padded to a 16-byte multiple
    before encryption). A fresh random 16-byte IV is used per packet and is
    prepended to the ciphertext after the 1-byte security flag.

Key derivation (com.thingclips.sdk.bluetooth.bqbqqqd.getSecretKeyN):
    login_key   = local_key[:6]                 (UTF-8 bytes)
    flag 4 key  = MD5(login_key)                 (device-info request)
    flag 5 key  = MD5(login_key + srand)         (normal control traffic)

CRC-16 (com.thingclips.sdk.bluetooth.qbdddpd):
    init 0xFFFF, poly 0xA001 (Modbus/reflected), big-endian output.
"""

import hashlib
import os
from typing import Optional

try:
    from Crypto.Cipher import AES as _AES
    HAS_CRYPTO = True
except ImportError:  # pragma: no cover
    try:
        from Cryptodome.Cipher import AES as _AES
        HAS_CRYPTO = True
    except ImportError:
        HAS_CRYPTO = False
        _AES = None

from .constants import (
    SECURITY_FLAG_LOGIN, SECURITY_FLAG_SESSION,
    CRC16_INIT, CRC16_POLY,
)


def _require_crypto() -> None:
    if not HAS_CRYPTO:
        raise ImportError(
            "pycryptodome is required for encryption. "
            "Install with: pip install pycryptodome"
        )


def md5(data: bytes) -> bytes:
    """16-byte MD5 digest (Tuya's key-derivation primitive)."""
    return hashlib.md5(data).digest()


def login_key(local_key) -> bytes:
    """
    Derive the 6-byte login key from the Tuya local key.

    `local_key` is the 16-character device key obtained from the Tuya cloud
    after the device is bound. The login key is its first 6 bytes.
    """
    if isinstance(local_key, str):
        local_key = local_key.encode("utf-8")
    if len(local_key) < 6:
        raise ValueError("local_key must be at least 6 bytes")
    return bytes(local_key[:6])


def secret_key_for_flag(flag: int, login_key_bytes: bytes,
                        srand: Optional[bytes] = None) -> bytes:
    """
    Return the 16-byte AES key for a given security flag.

    flag 4 → MD5(login_key)
    flag 5 → MD5(login_key + srand)   (srand from the device-info response)
    """
    if flag == SECURITY_FLAG_LOGIN:
        return md5(login_key_bytes)
    if flag == SECURITY_FLAG_SESSION:
        if not srand:
            raise ValueError("srand required for session key (flag 5)")
        return md5(login_key_bytes + srand)
    raise ValueError(f"No key derivation for security flag {flag}")


def random_iv() -> bytes:
    """A fresh 16-byte IV for a frame."""
    return os.urandom(16)


def _pad16(data: bytes) -> bytes:
    """Zero-pad to a multiple of 16 bytes (Tuya uses NoPadding + manual zero pad)."""
    rem = len(data) % 16
    if rem:
        data = data + b"\x00" * (16 - rem)
    return data


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-128-CBC encrypt. `plaintext` is zero-padded to a 16-byte multiple."""
    _require_crypto()
    if len(key) != 16:
        raise ValueError("AES key must be 16 bytes")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    cipher = _AES.new(key, _AES.MODE_CBC, iv)
    return cipher.encrypt(_pad16(plaintext))


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """AES-128-CBC decrypt. Returns the raw (still zero-padded) plaintext."""
    _require_crypto()
    if len(key) != 16:
        raise ValueError("AES key must be 16 bytes")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    if len(ciphertext) % 16 != 0:
        raise ValueError("ciphertext length must be a multiple of 16")
    cipher = _AES.new(key, _AES.MODE_CBC, iv)
    return cipher.decrypt(ciphertext)


def crc16(data: bytes) -> int:
    """CRC-16 (init 0xFFFF, poly 0xA001) — the Tuya BLE frame checksum."""
    crc = CRC16_INIT
    for b in data:
        crc ^= b & 0xFF
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ CRC16_POLY
            else:
                crc >>= 1
    return crc & 0xFFFF
