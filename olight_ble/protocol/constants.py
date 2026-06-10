"""
Tuya BLE constants — verified against Olight2.apk decompilation
(com.thingclips.sdk.bluetooth / com.thingclips.sdk.ble).

The Olight app speaks the standard *modern* Tuya BLE protocol. Connected
control happens over the 0x1910 GATT service; 0xFD50 is only the advertising
service UUID.
"""

import uuid as _uuid


def _sig_uuid(short: int) -> _uuid.UUID:
    """Expand a 16-bit Bluetooth SIG UUID to its 128-bit form."""
    return _uuid.UUID(f"0000{short:04X}-0000-1000-8000-00805F9B34FB")


# ── BLE GATT UUIDs (connected channel) ──────────────────────────────────────────
# Verified: service 0x1910, notify 0x2B10, write 0x2B11.
SERVICE_UUID_16 = 0x1910
CHAR_UUID_NOTIFY_16 = 0x2B10   # device → phone (notify)
CHAR_UUID_WRITE_16 = 0x2B11    # phone → device (write, usually write-without-response)

SERVICE_UUID = _sig_uuid(SERVICE_UUID_16)
CHAR_UUID_NOTIFY = _sig_uuid(CHAR_UUID_NOTIFY_16)
CHAR_UUID_WRITE = _sig_uuid(CHAR_UUID_WRITE_16)

# Advertising service UUID (used only to recognise Tuya devices while scanning).
ADV_SERVICE_UUID_16 = 0xFD50
ADV_SERVICE_UUID = _sig_uuid(ADV_SERVICE_UUID_16)


# ── Frame type codes (the 2-byte `code` field) ──────────────────────────────────
# Extracted from bqbqqqd.java (pairDevice/publishDps/queryDps/resetDevice/requestOTA).
FRM_DEVICE_INFO = 0      # query device info (returns srand + auth key)
FRM_PAIR = 1             # pair / bind request
FRM_DP_WRITE = 2         # send DP values to the device
FRM_DP_QUERY = 4         # query current DP values
FRM_DEVICE_RESET = 6     # reset / unbind
FRM_OTA_START = 12       # begin OTA

# Device → phone responses set the high bit of the code (0x8000 | request_code).
FRM_RESPONSE_FLAG = 0x8000


# ── Security flags (the 1-byte envelope prefix) ─────────────────────────────────
# Selects which key encrypts the frame (see crypto.secret_key_for_flag).
SECURITY_FLAG_NONE = 0      # plaintext (0x00 + frame), legacy only
SECURITY_FLAG_AUTH = 1      # auth key (v4 super-security)
SECURITY_FLAG_PAIR = 2      # new-pairing key
SECURITY_FLAG_LOGIN = 4     # MD5(login_key)            — device-info request
SECURITY_FLAG_SESSION = 5   # MD5(login_key + srand)    — normal control traffic


# ── DP (Data Point) types ───────────────────────────────────────────────────────
DP_TYPE_RAW = 0      # raw bytes
DP_TYPE_BOOL = 1     # boolean (0 = off, 1 = on)
DP_TYPE_VALUE = 2    # signed 32-bit integer (big-endian)
DP_TYPE_ENUM = 3     # enumeration (1 byte)
DP_TYPE_STRING = 4   # UTF-8 string
DP_TYPE_BITMAP = 5   # bitmap


# ── Protocol / transport ────────────────────────────────────────────────────────
# Packet protocol version goes in the first fragment header as (version << 4).
# Modern Tuya BLE devices (incl. Olight Sphere) negotiate v3; OTA uses v2.
DEFAULT_PROTOCOL_VERSION = 3

DEFAULT_MTU = 20          # minimum BLE ATT MTU
PREFERRED_MTU = 247       # request this; chunk size is max(20, mtu-3) - header

# CRC-16 (verified: init 0xFFFF, poly 0xA001, big-endian output)
CRC16_INIT = 0xFFFF
CRC16_POLY = 0xA001


# ── Timeouts (seconds) ──────────────────────────────────────────────────────────
CONNECT_TIMEOUT = 20.0
HANDSHAKE_TIMEOUT = 10.0
RESPONSE_TIMEOUT = 5.0
