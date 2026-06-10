"""
Tuya BLE framing — verified against Olight2.apk.

Three layers, outermost last:

1. Frame body (qqpdpbb.bdpdqbp):
       sn(4 BE) | ack(4 BE) | code(2 BE) | len(2 BE) | data(len) | crc16(2 BE)

2. Secure envelope (bbqqpqb.pdqppqb + qqpdpbb.bdpdqbp):
       flag(1) | iv(16) | AES-128-CBC( zero-pad-to-16( frame_body ) )
   When flag == 0 the body is sent in the clear: 0x00 | frame_body.

3. GATT fragmentation (ddqpbqb.bdpdqbp): the envelope blob is split across
   BLE writes. Each fragment starts with an LEB128 packet number; fragment 0
   additionally carries LEB128(total_len) and one byte (protocol_version << 4).
       fragment0 = leb128(0) | leb128(total_len) | (ver<<4) | chunk
       fragmentN = leb128(N) | chunk
   Chunk budget per fragment is max(20, mtu-3) - header_len.
"""

import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .constants import DEFAULT_PROTOCOL_VERSION, SECURITY_FLAG_NONE
from .crypto import aes_cbc_encrypt, aes_cbc_decrypt, crc16, random_iv


# ── Layer 1: frame body ─────────────────────────────────────────────────────────

@dataclass
class TuyaFrame:
    """A decoded Tuya BLE frame body."""
    sn: int           # sequence number
    ack: int          # ack/response-to sequence number (0 for app→device requests)
    code: int         # frame type code (see constants.FRM_*)
    data: bytes       # payload

    def to_bytes(self) -> bytes:
        """Serialize: sn(4) ack(4) code(2) len(2) data crc16(2), all big-endian."""
        head = struct.pack(">IIHH", self.sn & 0xFFFFFFFF, self.ack & 0xFFFFFFFF,
                           self.code & 0xFFFF, len(self.data))
        body = head + self.data
        return body + struct.pack(">H", crc16(body))

    @classmethod
    def from_bytes(cls, raw: bytes, verify_crc: bool = True) -> "TuyaFrame":
        """Parse a decrypted (zero-padding tolerated) frame body."""
        if len(raw) < 12:
            raise ValueError(f"frame too short: {len(raw)} bytes")
        sn, ack, code, length = struct.unpack(">IIHH", raw[:12])
        end = 12 + length
        if end + 2 > len(raw):
            raise ValueError("frame length field exceeds buffer")
        data = raw[12:end]
        if verify_crc:
            expected = struct.unpack(">H", raw[end:end + 2])[0]
            actual = crc16(raw[:end])
            if expected != actual:
                raise ValueError(f"CRC mismatch: got {actual:#06x}, want {expected:#06x}")
        return cls(sn=sn, ack=ack, code=code, data=data)


# ── Layer 2: secure envelope ────────────────────────────────────────────────────

def build_secure_packet(flag: int, key: Optional[bytes], frame: bytes,
                        iv: Optional[bytes] = None) -> bytes:
    """
    Wrap a serialized frame body in the security envelope.

    flag == 0 → 0x00 | frame (no encryption).
    Otherwise → flag | iv(16) | AES-128-CBC(key, iv, zero-pad(frame)).
    """
    if flag == SECURITY_FLAG_NONE:
        return bytes([SECURITY_FLAG_NONE]) + frame
    if key is None:
        raise ValueError("key required for encrypted security flag")
    if iv is None:
        iv = random_iv()
    ciphertext = aes_cbc_encrypt(key, iv, frame)
    return bytes([flag & 0xFF]) + iv + ciphertext


def parse_secure_packet(blob: bytes, key: Optional[bytes]) -> Tuple[int, bytes]:
    """
    Unwrap a security envelope. Returns (flag, decrypted_body).

    The caller picks `key` from the leading flag byte (see
    crypto.secret_key_for_flag). For flag 0 the body is returned as-is.
    """
    if not blob:
        raise ValueError("empty packet")
    flag = blob[0]
    if flag == SECURITY_FLAG_NONE:
        return flag, blob[1:]
    if len(blob) < 17:
        raise ValueError("encrypted packet too short for IV")
    if key is None:
        raise ValueError(f"key required to decrypt security flag {flag}")
    iv = blob[1:17]
    ciphertext = blob[17:]
    return flag, aes_cbc_decrypt(key, iv, ciphertext)


# ── Layer 3: GATT fragmentation ─────────────────────────────────────────────────

def encode_leb128(value: int) -> bytes:
    """Unsigned LEB128 (base-128, little-endian, high bit = continuation)."""
    if value < 0:
        raise ValueError("LEB128 value must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_leb128(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode an LEB128 integer. Returns (value, new_offset)."""
    result = 0
    shift = 0
    pos = offset
    while pos < len(data):
        byte = data[pos]
        result |= (byte & 0x7F) << shift
        pos += 1
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("truncated LEB128")


def split_packets(blob: bytes, mtu: int = 20,
                  protocol_version: int = DEFAULT_PROTOCOL_VERSION) -> List[bytes]:
    """
    Fragment an envelope blob into BLE-writable packets.

    Matches ddqpbqb.bdpdqbp: chunk budget = max(20, mtu-3) - header_len, and
    the first fragment carries the total length and (protocol_version << 4).
    """
    chunk_max = max(20, mtu - 3)
    packets: List[bytes] = []
    total = len(blob)
    pos = 0
    pkt_num = 0
    while True:
        header = bytearray(encode_leb128(pkt_num))
        if pkt_num == 0:
            header += encode_leb128(total)
            header.append((protocol_version << 4) & 0xFF)
        budget = chunk_max - len(header)
        if budget <= 0:
            raise ValueError("MTU too small for packet header")
        chunk = blob[pos:pos + budget]
        packets.append(bytes(header) + chunk)
        pos += len(chunk)
        pkt_num += 1
        if pos >= total:
            break
    return packets


class PacketReassembler:
    """
    Reassembles inbound BLE fragments into complete envelope blobs.

    Feed each notification to `feed`; it returns a finished blob (the
    flag|iv|ciphertext envelope) when the announced length is reached, else None.
    """

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._expected = 0
        self._active = False

    def reset(self) -> None:
        self._buffer.clear()
        self._expected = 0
        self._active = False

    def feed(self, fragment: bytes) -> Optional[bytes]:
        if not fragment:
            return None
        pkt_num, offset = decode_leb128(fragment, 0)
        if pkt_num == 0:
            self._buffer.clear()
            self._expected, offset = decode_leb128(fragment, offset)
            offset += 1  # skip the (protocol_version << 4) byte
            self._active = True
        elif not self._active:
            # Mid-stream fragment without a header; ignore.
            return None
        self._buffer += fragment[offset:]
        if self._expected and len(self._buffer) >= self._expected:
            blob = bytes(self._buffer[:self._expected])
            self.reset()
            return blob
        return None
