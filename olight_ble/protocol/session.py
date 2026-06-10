"""
Tuya BLE session state machine.

Pure protocol logic (no I/O): given the device's local key + uuid, it builds
the outbound packets for the handshake and DP traffic, and parses inbound
frames. A transport layer (device.OlightDevice) feeds it bytes and writes the
packets it produces.

Handshake (verified against bqbqqqd.java):
    1. FRM_DEVICE_INFO (flag 4, key = MD5(login_key)) → response carries srand,
       auth key, versions, bind state.
    2. FRM_PAIR (flag 5, key = MD5(login_key + srand)), data = uuid(16, padded
       with 0xFF) + login_key → response confirms bind status.
    3. From then on FRM_DP_WRITE / FRM_DP_QUERY use flag 5.
"""

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Dict

from .constants import (
    FRM_DEVICE_INFO, FRM_PAIR, FRM_DP_WRITE, FRM_DP_QUERY, FRM_DEVICE_RESET,
    FRM_RESPONSE_FLAG,
    SECURITY_FLAG_LOGIN, SECURITY_FLAG_SESSION, SECURITY_FLAG_NONE,
    DEFAULT_PROTOCOL_VERSION,
)
from .crypto import login_key as derive_login_key, secret_key_for_flag
from .frame import (
    TuyaFrame, build_secure_packet, parse_secure_packet, split_packets,
    PacketReassembler,
)
from .dp import DpBean, parse_dps, encode_dps


@dataclass
class DeviceInfo:
    """Parsed device-info response (subset of DeviceInfoRep.parseRep)."""
    device_version: str
    protocol_version: str
    flag: int
    is_bind: bool
    srand: bytes
    hardware_version: str
    auth_key: bytes
    raw: bytes = field(repr=False, default=b"")

    @classmethod
    def parse(cls, data: bytes) -> "DeviceInfo":
        if len(data) < 46:
            raise ValueError(f"device-info response too short: {len(data)} bytes")
        dev_ver = f"{data[0]}.{data[1]}"
        proto_ver = f"{data[2]}.{data[3]}"
        flag = data[4]
        is_bind = data[5] == 1
        srand = data[6:12]
        hw_ver = f"{data[12]}.{data[13]}"
        auth_key = data[14:46]
        return cls(device_version=dev_ver, protocol_version=proto_ver, flag=flag,
                   is_bind=is_bind, srand=srand, hardware_version=hw_ver,
                   auth_key=auth_key, raw=data)

    @property
    def protocol_major(self) -> int:
        try:
            return int(self.protocol_version.split(".")[0])
        except (ValueError, IndexError):
            return DEFAULT_PROTOCOL_VERSION


@dataclass
class ParsedFrame:
    """A decoded inbound frame plus its decrypted payload."""
    flag: int
    sn: int
    ack: int
    code: int
    data: bytes

    @property
    def is_response(self) -> bool:
        return bool(self.code & FRM_RESPONSE_FLAG)

    @property
    def request_code(self) -> int:
        """The request code this frame responds to (high bit cleared)."""
        return self.code & ~FRM_RESPONSE_FLAG

    @property
    def dps(self) -> List[DpBean]:
        return parse_dps(self.data)


class TuyaBLESession:
    """
    Holds key state + sequence numbers and (de)serializes the protocol.

    Usage:
        s = TuyaBLESession(uuid="...", local_key="...")
        for pkt in s.build_device_info_request(mtu): write(pkt)
        ...feed inbound notifications to s.feed(); on a device-info frame call
        s.apply_device_info(frame) before building the pair request.
    """

    def __init__(self, uuid: str, local_key, mtu: int = 20,
                 protocol_version: int = DEFAULT_PROTOCOL_VERSION):
        self.uuid = uuid
        self.login_key = derive_login_key(local_key)
        self.mtu = mtu
        self.protocol_version = protocol_version
        self.srand: Optional[bytes] = None
        self.device_info: Optional[DeviceInfo] = None
        self._sn = 0
        self._reassembler = PacketReassembler()

    # ── sequence / keys ──────────────────────────────────────────────────────
    def _next_sn(self) -> int:
        self._sn = (self._sn + 1) & 0xFFFFFFFF
        return self._sn

    def _key_for_flag(self, flag: int) -> Optional[bytes]:
        if flag == SECURITY_FLAG_NONE:
            return None
        return secret_key_for_flag(flag, self.login_key, self.srand)

    # ── outbound ─────────────────────────────────────────────────────────────
    def _build(self, code: int, flag: int, data: bytes = b"",
               ack: int = 0) -> List[bytes]:
        frame = TuyaFrame(sn=self._next_sn(), ack=ack, code=code, data=data)
        blob = build_secure_packet(flag, self._key_for_flag(flag), frame.to_bytes())
        return split_packets(blob, mtu=self.mtu,
                             protocol_version=self.protocol_version)

    def build_device_info_request(self) -> List[bytes]:
        return self._build(FRM_DEVICE_INFO, SECURITY_FLAG_LOGIN)

    def build_pair_request(self) -> List[bytes]:
        if self.srand is None:
            raise RuntimeError("device info (srand) not yet received")
        data = _encode_uuid(self.uuid) + self.login_key
        return self._build(FRM_PAIR, SECURITY_FLAG_SESSION, data)

    def build_dp_write(self, dps: Dict[int, object],
                       schema: Optional[Dict[int, int]] = None) -> List[bytes]:
        return self._build(FRM_DP_WRITE, SECURITY_FLAG_SESSION,
                           encode_dps(dps, schema))

    def build_dp_query(self) -> List[bytes]:
        return self._build(FRM_DP_QUERY, SECURITY_FLAG_SESSION)

    def build_reset(self) -> List[bytes]:
        return self._build(FRM_DEVICE_RESET, SECURITY_FLAG_SESSION)

    # ── inbound ──────────────────────────────────────────────────────────────
    def feed(self, fragment: bytes) -> Optional[ParsedFrame]:
        """
        Feed one BLE notification. Returns a ParsedFrame once a full, decrypted
        frame is available, else None (more fragments expected).
        """
        blob = self._reassembler.feed(fragment)
        if blob is None:
            return None
        flag = blob[0]
        key = self._key_for_flag(flag) if flag != SECURITY_FLAG_NONE else None
        _, body = parse_secure_packet(blob, key)
        frame = TuyaFrame.from_bytes(body, verify_crc=True)
        return ParsedFrame(flag=flag, sn=frame.sn, ack=frame.ack,
                           code=frame.code, data=frame.data)

    def apply_device_info(self, frame: ParsedFrame) -> DeviceInfo:
        """Record srand/versions from a device-info response frame."""
        info = DeviceInfo.parse(frame.data)
        self.device_info = info
        self.srand = info.srand
        # Track the negotiated protocol version for subsequent fragment headers.
        self.protocol_version = info.protocol_major
        return info


def _encode_uuid(uuid: str) -> bytes:
    """
    Encode the device UUID for the pair frame: UTF-8 bytes padded to 16 with
    0xFF (pppbpdp.bdpdqbp). UUIDs are typically <=16 ASCII chars.
    """
    raw = uuid.encode("utf-8") if isinstance(uuid, str) else bytes(uuid)
    if len(raw) >= 16:
        return raw[:16]
    return raw + b"\xFF" * (16 - len(raw))
