"""
Tuya BLE protocol layer.

Implements the framing, DP codec, cryptography, and session state machine the
Olight app uses, verified against Olight2.apk (com.thingclips.sdk.bluetooth).
"""

from .constants import (
    SERVICE_UUID, CHAR_UUID_NOTIFY, CHAR_UUID_WRITE,
    ADV_SERVICE_UUID,
    FRM_DEVICE_INFO, FRM_PAIR, FRM_DP_WRITE, FRM_DP_QUERY, FRM_DEVICE_RESET,
    SECURITY_FLAG_LOGIN, SECURITY_FLAG_SESSION,
    DP_TYPE_RAW, DP_TYPE_BOOL, DP_TYPE_VALUE, DP_TYPE_ENUM, DP_TYPE_STRING,
    DP_TYPE_BITMAP,
)
from .crypto import (
    md5, login_key, secret_key_for_flag,
    aes_cbc_encrypt, aes_cbc_decrypt, crc16, random_iv,
)
from .frame import (
    TuyaFrame, build_secure_packet, parse_secure_packet,
    split_packets, encode_leb128, decode_leb128, PacketReassembler,
)
from .dp import (
    DpType, DpBean, parse_dps, encode_dp, encode_dps, dps_to_json, json_to_dps,
)
from .session import TuyaBLESession, DeviceInfo, ParsedFrame
from .scan import parse_advertising_data, ScanDevice

__all__ = [
    # constants
    "SERVICE_UUID", "CHAR_UUID_NOTIFY", "CHAR_UUID_WRITE", "ADV_SERVICE_UUID",
    "FRM_DEVICE_INFO", "FRM_PAIR", "FRM_DP_WRITE", "FRM_DP_QUERY", "FRM_DEVICE_RESET",
    "SECURITY_FLAG_LOGIN", "SECURITY_FLAG_SESSION",
    "DP_TYPE_RAW", "DP_TYPE_BOOL", "DP_TYPE_VALUE", "DP_TYPE_ENUM",
    "DP_TYPE_STRING", "DP_TYPE_BITMAP",
    # crypto
    "md5", "login_key", "secret_key_for_flag",
    "aes_cbc_encrypt", "aes_cbc_decrypt", "crc16", "random_iv",
    # frame
    "TuyaFrame", "build_secure_packet", "parse_secure_packet",
    "split_packets", "encode_leb128", "decode_leb128", "PacketReassembler",
    # dp
    "DpType", "DpBean", "parse_dps", "encode_dp", "encode_dps",
    "dps_to_json", "json_to_dps",
    # session
    "TuyaBLESession", "DeviceInfo", "ParsedFrame",
    # scan
    "parse_advertising_data", "ScanDevice",
]
