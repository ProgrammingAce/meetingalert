"""
BLE scanner for Tuya/Olight devices.

Uses bleak's advertisement callback and filters for the Tuya 0xFD50 service.
"""

import asyncio
import logging
from typing import List, Optional, Callable, Dict

from .protocol.scan import ScanDevice, parse_advertising_data, is_tuya_advertisement
from .protocol.constants import ADV_SERVICE_UUID

log = logging.getLogger(__name__)


class BLEScanner:
    """Scan for Tuya BLE devices via bleak."""

    def __init__(self) -> None:
        self._discovered: Dict[str, ScanDevice] = {}

    async def scan(self, timeout: float = 10.0,
                   callback: Optional[Callable[[ScanDevice], None]] = None,
                   tuya_only: bool = True) -> List[ScanDevice]:
        """
        Scan for `timeout` seconds and return discovered devices.

        Args:
            timeout: scan duration (seconds)
            callback: optional per-device callback as they are found
            tuya_only: if True, only return devices advertising the Tuya service
        """
        try:
            from bleak import BleakScanner
        except ImportError as exc:  # pragma: no cover
            raise ImportError("bleak is required. Install with: pip install bleak") from exc

        self._discovered.clear()

        def detection_callback(device, adv):
            is_tuya = is_tuya_advertisement(adv.service_uuids, adv.service_data)
            if tuya_only and not is_tuya:
                return
            dev = parse_advertising_data(
                adv.service_uuids, adv.service_data,
                device.address, adv.local_name or device.name or "",
                adv.rssi if adv.rssi is not None else 0,
            )
            key = device.address.lower()
            prev = self._discovered.get(key)
            if prev is None or dev.rssi > prev.rssi:
                self._discovered[key] = dev
                log.info("Discovered %s", dev)
                if callback:
                    callback(dev)

        log.info("Scanning for Tuya BLE devices (%.0fs)...", timeout)
        scanner = BleakScanner(
            detection_callback=detection_callback,
            service_uuids=[str(ADV_SERVICE_UUID)] if tuya_only else None,
        )
        await scanner.start()
        try:
            await asyncio.sleep(timeout)
        finally:
            await scanner.stop()

        devices = list(self._discovered.values())
        log.info("Found %d device(s)", len(devices))
        return devices

    def scan_sync(self, timeout: float = 10.0,
                  callback: Optional[Callable[[ScanDevice], None]] = None,
                  tuya_only: bool = True) -> List[ScanDevice]:
        """Synchronous wrapper around :meth:`scan`."""
        return asyncio.run(self.scan(timeout, callback, tuya_only))
