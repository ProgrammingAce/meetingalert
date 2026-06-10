#!/usr/bin/env python3
"""
Examples for olight_ble.

  python example.py                       # offline protocol demo (no device)
  python example.py --scan                # scan for Tuya/Olight devices
  python example.py --control <mac> <local_key> <uuid>

`local_key` and `uuid` come from the Tuya cloud after the device is bound to a
Tuya account — the same secrets the app fetches. They cannot be recovered from
the BLE advertisement alone.
"""

import asyncio
import os
import sys

# Allow running directly: `python olight_ble/example.py`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from olight_ble import BLEScanner, OlightDevice
from olight_ble.protocol import (
    encode_dp, encode_dps, parse_dps, DpType,
    TuyaFrame, build_secure_packet, split_packets,
    md5, login_key, secret_key_for_flag, SECURITY_FLAG_SESSION,
)
from olight_ble.protocol.constants import FRM_DP_WRITE


async def scan_example():
    scanner = BLEScanner()

    def on_discover(dev):
        print(f"  {dev.address} | {dev.name!r} | uuid={dev.device_uuid} | rssi={dev.rssi}")

    devices = await scanner.scan(timeout=10, callback=on_discover)
    print(f"\nTotal: {len(devices)} Tuya device(s)\n")
    return devices


async def control_example(mac: str, local_key: str, uuid: str):
    dev = OlightDevice(mac, local_key=local_key, uuid=uuid)
    await dev.connect()                 # GATT connect + device-info + pair
    print(f"Connected; device info: {dev.device_info}")
    try:
        print("Turning on…");           await dev.turn_on()
        print("Brightness → 500…");      await dev.set_brightness(500)
        print("Querying DPs…")
        for dp in await dev.query_dps():
            print(f"  DP {dp.id}: type={dp.type} value={dp.value}")
    finally:
        await dev.disconnect()
        print("Disconnected")


def demo_protocol():
    """Build a real DP-write packet stream offline (no device needed)."""
    print("=== DP encoding ===")
    print("switch ON  →", encode_dp(1, DpType.BOOL, True).to_bytes().hex())
    print("brightness →", encode_dp(2, DpType.VALUE, 500).to_bytes().hex())
    dps = encode_dps({1: True, 2: 500}, {1: DpType.BOOL, 2: DpType.VALUE})
    print("multi-DP   →", dps.hex())
    print("parsed     →", [(d.id, d.value) for d in parse_dps(dps)])

    print("\n=== Full packet (as written to char 0x2B11) ===")
    lk = login_key("0123456789abcdef")               # local_key[:6]
    srand = bytes(range(6))                            # from device-info response
    key = secret_key_for_flag(SECURITY_FLAG_SESSION, lk, srand)  # MD5(login+srand)
    frame = TuyaFrame(sn=1, ack=0, code=FRM_DP_WRITE, data=dps).to_bytes()
    blob = build_secure_packet(SECURITY_FLAG_SESSION, key, frame)
    print("envelope   →", blob.hex(), f"({len(blob)} bytes: flag|iv16|cbc)")
    for i, pkt in enumerate(split_packets(blob, mtu=20, protocol_version=3)):
        print(f"  fragment {i} → {pkt.hex()}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--scan":
        asyncio.run(scan_example())
    elif len(sys.argv) > 1 and sys.argv[1] == "--control":
        if len(sys.argv) < 5:
            print("Usage: python example.py --control <mac> <local_key> <uuid>")
            sys.exit(1)
        asyncio.run(control_example(sys.argv[2], sys.argv[3], sys.argv[4]))
    else:
        demo_protocol()
