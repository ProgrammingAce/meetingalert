"""
Bluetooth Mesh network + transport encode/decode for sending access messages
over a GATT Proxy connection.

Scope kept deliberately small: unsegmented access messages (≤11-byte access
payload after the 4-byte TransMIC fits one segment) addressed to a unicast,
AppKey-encrypted, NetMIC 32-bit. That covers Light HSL Set / Generic OnOff /
Tuya vendor DP — everything we need to drive the Spheres.

The encoder is validated byte-for-byte against the Olight app's own captured
traffic (see mesh/test_encode.py). Crypto is validated against the mesh spec
(mesh/test_crypto.py).
"""
from dataclasses import dataclass
from . import crypto as C


@dataclass
class MeshContext:
    net_key: bytes
    app_key: bytes
    iv_index: int = 0          # 4-byte IV index

    def __post_init__(self):
        self.nid, self.enc_key, self.priv_key = C.k2(self.net_key, b"\x00")
        self.aid = C.k4(self.app_key)
        self.network_id = C.k3(self.net_key)   # advertised in the proxy beacon

    @property
    def iv(self) -> bytes:
        return self.iv_index.to_bytes(4, "big")


def _u16(x) -> bytes:
    return x if isinstance(x, (bytes, bytearray)) else int(x).to_bytes(2, "big")


def encode_access(ctx: MeshContext, src, dst, seq: int, access: bytes,
                  ttl: int = 8) -> bytes:
    """
    Build a complete network PDU (the bytes that go into a Proxy 'network' PDU)
    for an unsegmented, AppKey-encrypted access message.
    """
    src, dst = _u16(src), _u16(dst)
    seq3 = seq.to_bytes(3, "big")

    # upper transport: AppKey AES-CCM (TransMIC 32-bit). App nonce type 0x01.
    app_nonce = b"\x01\x00" + seq3 + src + dst + ctx.iv
    upper = C.aes_ccm(ctx.app_key, app_nonce, access, b"", 4)

    # lower transport (unsegmented access): SEG=0, AKF=1, AID
    lower = bytes([0x40 | (ctx.aid & 0x3F)]) + upper

    # network: AES-CCM over (DST || lower), NetMIC 32-bit (CTL=0). Net nonce 0x00.
    ctl_ttl = ttl & 0x7F
    net_nonce = b"\x00" + bytes([ctl_ttl]) + seq3 + src + b"\x00\x00" + ctx.iv
    net_ct = C.aes_ccm(ctx.enc_key, net_nonce, dst + lower, b"", 4)

    # obfuscate header (CTL/TTL, SEQ, SRC)
    header = bytes([ctl_ttl]) + seq3 + src
    pecb = C.aes_ecb(ctx.priv_key, b"\x00" * 5 + ctx.iv + net_ct[:7])[:6]
    obf = bytes(a ^ b for a, b in zip(header, pecb))

    ivi_nid = ((ctx.iv_index & 1) << 7) | ctx.nid
    return bytes([ivi_nid]) + obf + net_ct


def decode_network(ctx: MeshContext, pdu: bytes):
    """
    Decode a network PDU → (src, dst, seq, ctl, ttl, lower_transport_bytes).
    Raises on MIC failure / NID mismatch. (Used for tests + status parsing.)
    """
    if (pdu[0] & 0x7F) != ctx.nid:
        raise ValueError("NID mismatch")
    obf, enc = pdu[1:7], pdu[7:]
    pecb = C.aes_ecb(ctx.priv_key, b"\x00" * 5 + ctx.iv + enc[:7])[:6]
    hdr = bytes(a ^ b for a, b in zip(obf, pecb))
    ctl, ttl = hdr[0] >> 7, hdr[0] & 0x7F
    seq = int.from_bytes(hdr[1:4], "big")
    src = hdr[4:6]
    mic = 8 if ctl else 4
    net_nonce = b"\x00" + bytes([hdr[0]]) + hdr[1:4] + src + b"\x00\x00" + ctx.iv
    pt = C.aes_ccm_decrypt(ctx.enc_key, net_nonce, enc, b"", mic)
    return src, pt[:2], seq, ctl, ttl, pt[2:]


def decode_access(ctx: MeshContext, src, dst, seq, lower):
    """Decode a lower-transport unsegmented access PDU → access bytes."""
    aid = lower[0] & 0x3F
    app_nonce = b"\x01\x00" + seq.to_bytes(3, "big") + _u16(src) + _u16(dst) + ctx.iv
    return C.aes_ccm_decrypt(ctx.app_key, app_nonce, lower[1:], b"", 4)


# ── Proxy PDU framing (single segment; our messages fit one MTU) ─────────────
def proxy_pdu(network_pdu: bytes, msg_type: int = 0) -> bytes:
    """Wrap a network PDU as a complete (SAR=0) Proxy PDU. type 0 = network."""
    return bytes([(0 << 6) | (msg_type & 0x3F)]) + network_pdu


# ── Access opcodes ───────────────────────────────────────────────────────────
LIGHT_HSL_GET = bytes.fromhex("826D")
LIGHT_HSL_SET = bytes.fromhex("8276")
LIGHT_HSL_SET_UNACK = bytes.fromhex("8277")
LIGHT_HSL_STATUS = 0x8278
GENERIC_ONOFF_GET = bytes.fromhex("8201")
GENERIC_ONOFF_SET = bytes.fromhex("8202")
GENERIC_ONOFF_SET_UNACK = bytes.fromhex("8203")
GENERIC_ONOFF_STATUS = 0x8204


def light_hsl_set(hue: int, sat: int = 0xFFFF, lightness: int = 0x8000,
                  tid: int = 0, ack: bool = True) -> bytes:
    """Light HSL Set access message. hue/sat/lightness are 16-bit (0..0xFFFF)."""
    op = LIGHT_HSL_SET if ack else LIGHT_HSL_SET_UNACK
    return (op
            + lightness.to_bytes(2, "little")
            + hue.to_bytes(2, "little")
            + sat.to_bytes(2, "little")
            + bytes([tid & 0xFF]))


def light_hsl_get() -> bytes:
    """Light HSL Get — asks the node to report its current HSL state."""
    return LIGHT_HSL_GET


def generic_onoff_set(on: bool, tid: int = 0, ack: bool = True) -> bytes:
    """Generic OnOff Set access message."""
    op = GENERIC_ONOFF_SET if ack else GENERIC_ONOFF_SET_UNACK
    return op + bytes([1 if on else 0, tid & 0xFF])


def generic_onoff_get() -> bytes:
    """Generic OnOff Get — asks the node to report its on/off state."""
    return GENERIC_ONOFF_GET


def split_opcode(access: bytes):
    """Split an access payload into (opcode_int, params). Handles the mesh
    1-/2-/3-byte opcode encoding (Mesh Profile §3.7.3.1)."""
    b0 = access[0]
    if b0 & 0x80 == 0:                 # 1 octet
        return b0, access[1:]
    if b0 & 0xC0 == 0x80:              # 2 octets
        return int.from_bytes(access[:2], "big"), access[2:]
    return int.from_bytes(access[:3], "big"), access[3:]   # 3 octets (vendor)


def parse_hsl_status(params: bytes):
    """Light HSL Status params → (lightness, hue, saturation), all 16-bit."""
    return (int.from_bytes(params[0:2], "little"),
            int.from_bytes(params[2:4], "little"),
            int.from_bytes(params[4:6], "little"))


def parse_onoff_status(params: bytes) -> bool:
    """Generic OnOff Status params → bool (present on/off state)."""
    return bool(params[0])


# Common colors (full saturation/lightness). Hue in 0..0xFFFF.
COLORS = {
    "red":    0x0000,
    "green":  0x5555,   # ~120°
    "blue":   0xAAAA,   # ~240°
    "yellow": 0x2AAA,
    "cyan":   0x7FFF,
    "purple": 0xC38E,
    "white":  0x0000,   # use sat=0 for white
}
