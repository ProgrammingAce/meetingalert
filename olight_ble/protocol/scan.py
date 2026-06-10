"""
Tuya BLE scan helpers.

Recognising a Tuya device while scanning is simple: it advertises the
0xFD50 service UUID. The rich advertising payload (product id, device uuid,
bind state) is AES-CCM protected and only fully recoverable with the product
key from the cloud, so we expose the easily-available fields and leave the
encrypted remainder as raw bytes.
"""

from dataclasses import dataclass
from typing import Optional

from .constants import ADV_SERVICE_UUID_16


@dataclass
class ScanDevice:
    """A discovered Tuya/Olight BLE device."""
    address: str                       # MAC / platform address
    name: str = ""                     # advertised local name
    rssi: int = 0
    device_uuid: Optional[str] = None  # Tuya device UUID (needed to pair)
    product_id: Optional[str] = None
    is_tuya: bool = False
    adv_service_data: Optional[bytes] = None  # raw 0xFD50 service data (CCM-protected)

    def __repr__(self) -> str:
        return (f"ScanDevice(address={self.address}, name={self.name!r}, "
                f"uuid={self.device_uuid!r}, tuya={self.is_tuya}, rssi={self.rssi})")


def parse_advertising_data(service_uuids, service_data: dict, mac: str,
                           name: str, rssi: int) -> ScanDevice:
    """
    Build a ScanDevice from bleak advertising data.

    Args:
        service_uuids: iterable of advertised service UUID strings
        service_data: {uuid_str: bytes} service-data map from the advertisement
        mac, name, rssi: basic device identity
    """
    dev = ScanDevice(address=mac, name=name or "", rssi=rssi)

    fd50 = f"0000{ADV_SERVICE_UUID_16:04x}-0000-1000-8000-00805f9b34fb"
    uuids = {str(u).lower() for u in (service_uuids or [])}
    if fd50 in uuids:
        dev.is_tuya = True
    for key, data in (service_data or {}).items():
        if str(key).lower() == fd50:
            dev.is_tuya = True
            dev.adv_service_data = bytes(data)

    return dev


def is_tuya_advertisement(service_uuids, service_data: dict) -> bool:
    """True if the advertisement carries the Tuya 0xFD50 service."""
    fd50 = f"0000{ADV_SERVICE_UUID_16:04x}-0000-1000-8000-00805f9b34fb"
    uuids = {str(u).lower() for u in (service_uuids or [])}
    if fd50 in uuids:
        return True
    return any(str(k).lower() == fd50 for k in (service_data or {}))
