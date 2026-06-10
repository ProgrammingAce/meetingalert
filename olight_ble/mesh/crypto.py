"""
Bluetooth Mesh cryptographic primitives (Mesh Profile spec §3.8).

Implemented with `cryptography` (AES-CMAC, AES-CCM, ECDH P-256). Every function
here is validated against the spec's published sample data in test_crypto.py —
run that BEFORE trusting any of this against a real device.

Functions:
  aes_cmac(key, msg)            – AES-CMAC (RFC 4493), the mesh MAC primitive
  s1(M)                         – the salt-generation function
  k1(N, salt, P)               – derived-key function
  k2(N, P) -> (nid, enc, priv)  – network key material
  k3(N) -> 8 bytes              – network ID
  k4(N) -> 6-bit AID            – application key identifier
  aes_ccm(...) / aes_ccm_decrypt(...)
  ecdh_p256(...)                – provisioning shared secret
"""
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = CMAC(AES(key))
    c.update(msg)
    return c.finalize()


def s1(m: bytes) -> bytes:
    """SALT generation: AES-CMAC with a zero key."""
    return aes_cmac(b"\x00" * 16, m)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    """k1(N, SALT, P) = AES-CMAC(AES-CMAC(SALT, N), P)."""
    t = aes_cmac(salt, n)
    return aes_cmac(t, p)


def k2(n: bytes, p: bytes):
    """
    k2(N, P) -> (NID:1 byte (7 bits), EncryptionKey:16, PrivacyKey:16).
    Used to derive network-layer key material from a NetKey.
    """
    salt = s1(b"smk2")
    t = aes_cmac(salt, n)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    nid = t1[-1] & 0x7F
    return nid, t2, t3


def k3(n: bytes) -> bytes:
    """k3(N) -> 8 bytes. Network ID."""
    salt = s1(b"smk3")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id64" + b"\x01")[-8:]


def k4(n: bytes) -> int:
    """k4(N) -> 6-bit AID (application key identifier)."""
    salt = s1(b"smk4")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id6" + b"\x01")[-1] & 0x3F


# ── AES-CCM (network/transport/provisioning encryption) ──────────────────────
def aes_ccm(key: bytes, nonce: bytes, plaintext: bytes,
            adata: bytes = b"", tag_len: int = 4) -> bytes:
    """AES-CCM encrypt → ciphertext || MIC(tag_len)."""
    return AESCCM(key, tag_length=tag_len).encrypt(nonce, plaintext, adata or None)


def aes_ccm_decrypt(key: bytes, nonce: bytes, ct_with_mic: bytes,
                    adata: bytes = b"", tag_len: int = 4) -> bytes:
    """AES-CCM decrypt+verify. Raises on bad MIC."""
    return AESCCM(key, tag_length=tag_len).decrypt(nonce, ct_with_mic, adata or None)


def aes_ecb(key: bytes, block: bytes) -> bytes:
    """Single-block AES-ECB (used for network header obfuscation, e2e)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    enc = Cipher(AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


# ── ECDH P-256 (provisioning) ────────────────────────────────────────────────
def ecdh_keypair():
    """Return (private_key_obj, public_xy:64 bytes) for provisioning."""
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return priv, raw[1:]            # strip 0x04 prefix → X||Y (64 bytes)


def ecdh_shared_secret(priv, peer_xy: bytes) -> bytes:
    """ECDH shared secret (the 32-byte X coordinate)."""
    peer = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), b"\x04" + peer_xy)
    return priv.exchange(ec.ECDH(), peer)
