"""
olight_ble — Python library for communicating with Olight BLE devices.

Two protocol families live here:

1. SIG-Mesh (``olight_ble.mesh``) — **this is what drives the Olight Spheres.**
   The lamps are Bluetooth SIG-Mesh nodes; control is the standard Light HSL /
   Generic OnOff models over a GATT-proxy connection. Start here:

       import asyncio
       from olight_ble import OlightMesh, MeshConfig, Device

       cfg = MeshConfig(
           net_key="00112233445566778899aabbccddeeff",   # your mesh NetKey (example)
           app_key="ffeeddccbbaa99887766554433221100",   # your mesh AppKey (example)
           devices=[Device("living-room", 0x0030)],
       )

       async def main():
           async with OlightMesh(cfg) as mesh:   # turn phone Bluetooth OFF first
               await mesh.set_color("living-room", "green")
               print(await mesh.get_hsl("living-room"))

       asyncio.run(main())

2. Point-to-point Tuya BLE (``OlightDevice``/``BLEScanner``) — a faithful
   implementation of the modern Tuya BLE GATT protocol (verified against
   Olight2.apk). NOTE: the Spheres are SIG-Mesh and are *not* driven by this
   path; it is kept for other Tuya-based Olight devices / reference.
"""

from .device import OlightDevice
from .scanner import BLEScanner
from .protocol import (
    TuyaBLESession, DeviceInfo, ParsedFrame,
    DpType, DpBean, TuyaFrame, ScanDevice,
)
from .mesh import OlightMesh, MeshConfig, Device, HslStatus

__version__ = "0.3.0"
__all__ = [
    # SIG-Mesh control (Olight Spheres)
    "OlightMesh", "MeshConfig", "Device", "HslStatus",
    # Point-to-point Tuya BLE
    "OlightDevice", "BLEScanner",
    "TuyaBLESession", "DeviceInfo", "ParsedFrame",
    "DpType", "DpBean", "TuyaFrame", "ScanDevice",
]
