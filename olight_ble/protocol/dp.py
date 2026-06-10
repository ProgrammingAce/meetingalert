"""
Data Point (DP) encoding/decoding for the Tuya BLE protocol.

Each DP is encoded as: [id(1)] [type(1)] [length(1)] [data(length)].
Several DPs are concatenated to form the payload of a FRM_DP_WRITE /
FRM_DP_QUERY-response frame.

Wire encodings (per Tuya DP spec; values big-endian):
    BOOL   → 1 byte  (0/1)
    VALUE  → 4 bytes  (signed int32, big-endian)
    ENUM   → 1 byte
    STRING → UTF-8 bytes
    BITMAP → 1/2/4 bytes
    RAW    → raw bytes
"""

import struct
import json
from enum import IntEnum
from dataclasses import dataclass
from typing import List, Dict, Optional, Any

from .constants import (
    DP_TYPE_RAW, DP_TYPE_BOOL, DP_TYPE_VALUE, DP_TYPE_ENUM,
    DP_TYPE_STRING, DP_TYPE_BITMAP,
)


class DpType(IntEnum):
    RAW = DP_TYPE_RAW
    BOOL = DP_TYPE_BOOL
    VALUE = DP_TYPE_VALUE
    ENUM = DP_TYPE_ENUM
    STRING = DP_TYPE_STRING
    BITMAP = DP_TYPE_BITMAP


@dataclass
class DpBean:
    """A single Data Point. Wire format: [id][type][len][data]."""
    id: int
    type: int
    len: int = 0
    data: bytes = b""

    @property
    def value(self) -> Any:
        """Decode `data` into a Python value based on `type`."""
        if self.type == DP_TYPE_BOOL:
            return bool(self.data[0]) if self.data else False
        if self.type == DP_TYPE_VALUE:
            return struct.unpack(">i", self.data.rjust(4, b"\x00")[:4])[0]
        if self.type in (DP_TYPE_ENUM, DP_TYPE_BITMAP):
            return int.from_bytes(self.data, "big") if self.data else 0
        if self.type == DP_TYPE_STRING:
            return self.data.decode("utf-8", errors="replace")
        return self.data  # RAW

    @value.setter
    def value(self, val: Any) -> None:
        """Encode a Python value into bytes for `type`."""
        if self.type == DP_TYPE_BOOL:
            self.data = bytes([1 if val else 0])
        elif self.type == DP_TYPE_VALUE:
            self.data = struct.pack(">i", int(val))
        elif self.type == DP_TYPE_ENUM:
            self.data = bytes([int(val) & 0xFF])
        elif self.type == DP_TYPE_BITMAP:
            v = int(val)
            length = 1 if v <= 0xFF else 2 if v <= 0xFFFF else 4
            self.data = v.to_bytes(length, "big")
        elif self.type == DP_TYPE_STRING:
            self.data = str(val).encode("utf-8")
        else:  # RAW
            self.data = val if isinstance(val, (bytes, bytearray)) else bytes(val)
        self.len = len(self.data)

    def to_bytes(self) -> bytes:
        return bytes([self.id & 0xFF, self.type & 0xFF, self.len & 0xFF]) + self.data

    @classmethod
    def from_bytes(cls, data: bytes, offset: int = 0) -> "DpBean":
        if len(data) < offset + 3:
            raise ValueError("DP too short for header")
        dp_id = data[offset]
        dp_type = data[offset + 1]
        dp_len = data[offset + 2]
        dp_data = data[offset + 3: offset + 3 + dp_len]
        if len(dp_data) < dp_len:
            raise ValueError(f"DP data too short: expected {dp_len}, got {len(dp_data)}")
        return cls(id=dp_id, type=dp_type, len=dp_len, data=dp_data)

    def __repr__(self) -> str:
        return (f"DpBean(id={self.id}, type={self.type}, len={self.len}, "
                f"value={self.value!r})")


def encode_dp(id: int, dp_type: int, value: Any) -> DpBean:
    bean = DpBean(id=id, type=dp_type)
    bean.value = value
    return bean


def encode_dps(dps: Dict[int, Any], dp_schema: Optional[Dict[int, int]] = None) -> bytes:
    """Encode {dp_id: value} into concatenated DP wire bytes."""
    result = bytearray()
    for dp_id, value in dps.items():
        dp_type = (dp_schema or {}).get(dp_id, _infer_type(value))
        result += encode_dp(dp_id, dp_type, value).to_bytes()
    return bytes(result)


def parse_dps(data: bytes) -> List[DpBean]:
    """Parse concatenated [id][type][len][data] records."""
    dps: List[DpBean] = []
    offset = 0
    while offset + 3 <= len(data):
        dp = DpBean.from_bytes(data, offset)
        dps.append(dp)
        offset += 3 + dp.len
    return dps


def _infer_type(value: Any) -> int:
    if isinstance(value, bool):
        return DP_TYPE_BOOL
    if isinstance(value, int):
        return DP_TYPE_VALUE
    if isinstance(value, str):
        return DP_TYPE_STRING
    if isinstance(value, (bytes, bytearray)):
        return DP_TYPE_RAW
    return DP_TYPE_VALUE


def dps_to_json(dps: List[DpBean]) -> str:
    """Render DPs as the Tuya JSON form: {"1": true, "2": 500, ...}."""
    out: Dict[str, Any] = {}
    for dp in dps:
        out[str(dp.id)] = dp.data.hex() if dp.type == DP_TYPE_RAW else dp.value
    return json.dumps(out)


def json_to_dps(json_str: str) -> Dict[str, Any]:
    return json.loads(json_str)
