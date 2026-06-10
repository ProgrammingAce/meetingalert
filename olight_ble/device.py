"""
Olight / Tuya BLE device controller.

Connects to a Tuya-based Olight device over the 0x1910 GATT service, runs the
device-info → pair handshake, and exposes DP read/write. The protocol logic
lives in :mod:`olight_ble.protocol.session`; this module is just the bleak
transport that drives it.

Requires, exactly like the app, two cloud-issued secrets obtained after the
device was bound to a Tuya account:
    * local_key  — the 16-char device key (login key = first 6 bytes)
    * uuid       — the Tuya device UUID

These come from the Tuya IoT cloud (e.g. the device "get factory infos" / device
details API); they are not recoverable from the BLE advertisement alone.
"""

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Union

from .protocol.session import TuyaBLESession, DeviceInfo, ParsedFrame
from .protocol.dp import DpBean
from .protocol.scan import ScanDevice
from .protocol.constants import (
    SERVICE_UUID, CHAR_UUID_NOTIFY, CHAR_UUID_WRITE,
    FRM_DEVICE_INFO, FRM_PAIR, FRM_DP_QUERY, FRM_DP_WRITE,
    FRM_RESPONSE_FLAG, PREFERRED_MTU,
    CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, RESPONSE_TIMEOUT,
)

log = logging.getLogger(__name__)


class OlightDevice:
    """
    Async controller for one Olight BLE device.

        dev = OlightDevice("AA:BB:...", local_key="xxxxxxxxxxxxxxxx", uuid="...")
        await dev.connect()          # connects + runs the handshake
        await dev.set_dp(1, True)    # turn on
        dps = await dev.query_dps()  # current DP values
        await dev.disconnect()
    """

    def __init__(self, address: Union[str, ScanDevice],
                 local_key: str, uuid: str):
        if isinstance(address, ScanDevice):
            uuid = uuid or address.device_uuid
            address = address.address
        if not local_key or not uuid:
            raise ValueError("local_key and uuid are required (obtained from Tuya cloud)")

        self.address = address
        self._local_key = local_key
        self._uuid = uuid
        self._client = None
        self._session: Optional[TuyaBLESession] = None
        self._connected = False
        self._paired = False
        self._mtu = 20

        # response request-code → Future, for responses whose ack we can't match by sn
        self._pending_by_code: Dict[int, "asyncio.Future[ParsedFrame]"] = {}
        self._dp_listeners: List[Callable[[List[DpBean]], None]] = []

    # ── properties ───────────────────────────────────────────────────────────
    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def is_paired(self) -> bool:
        return self._paired

    @property
    def device_info(self) -> Optional[DeviceInfo]:
        return self._session.device_info if self._session else None

    # ── connection / handshake ───────────────────────────────────────────────
    async def connect(self, timeout: float = CONNECT_TIMEOUT,
                      do_handshake: bool = True) -> bool:
        """Connect over GATT, subscribe to notifications, and (optionally) pair."""
        try:
            from bleak import BleakClient
        except ImportError as exc:  # pragma: no cover
            raise ImportError("bleak is required. Install with: pip install bleak") from exc

        log.info("Connecting to %s ...", self.address)
        self._client = BleakClient(self.address, timeout=timeout)
        await self._client.connect()

        # Confirm the Tuya service is present.
        services = self._client.services
        if services.get_service(SERVICE_UUID) is None:
            await self._client.disconnect()
            raise RuntimeError(f"Tuya service {SERVICE_UUID} not found on {self.address}")

        # Negotiated MTU (bleak exposes it post-connect on most backends).
        self._mtu = getattr(self._client, "mtu_size", 0) or 20

        self._session = TuyaBLESession(uuid=self._uuid, local_key=self._local_key,
                                       mtu=self._mtu)

        await self._client.start_notify(CHAR_UUID_NOTIFY, self._on_notify)
        self._connected = True
        log.info("Connected to %s (mtu=%d)", self.address, self._mtu)

        if do_handshake:
            await self.handshake()
        return True

    async def handshake(self, timeout: float = HANDSHAKE_TIMEOUT) -> DeviceInfo:
        """Run device-info then pair. Returns the parsed device info."""
        if not self._connected or self._session is None:
            raise RuntimeError("not connected")

        # 1. device info (gives us srand for the session key)
        info_frame = await self._request(
            self._session.build_device_info_request(),
            expect_code=FRM_DEVICE_INFO, timeout=timeout,
        )
        info = self._session.apply_device_info(info_frame)
        log.info("Device info: ver=%s proto=%s bind=%s",
                 info.device_version, info.protocol_version, info.is_bind)
        # MTU/version may have changed the fragmentation parameters.
        self._session.mtu = self._mtu

        # 2. pair (establishes the session under the session key)
        await self._request(
            self._session.build_pair_request(),
            expect_code=FRM_PAIR, timeout=timeout,
        )
        self._paired = True
        log.info("Paired with %s", self.address)
        return info

    async def disconnect(self) -> None:
        if self._client and self._connected:
            try:
                await self._client.stop_notify(CHAR_UUID_NOTIFY)
            except Exception:
                pass
            try:
                await self._client.disconnect()
            except Exception:
                pass
        self._connected = False
        self._paired = False
        for fut in list(self._pending_by_code.values()):
            if not fut.done():
                fut.cancel()
        self._pending_by_code.clear()
        log.info("Disconnected from %s", self.address)

    # ── DP operations ────────────────────────────────────────────────────────
    async def set_dp(self, dp_id: int, value: Any,
                     dp_type: Optional[int] = None) -> None:
        """Write a single DP."""
        schema = {dp_id: dp_type} if dp_type is not None else None
        await self.set_dps({dp_id: value}, schema)

    async def set_dps(self, dps: Dict[int, Any],
                      schema: Optional[Dict[int, int]] = None) -> None:
        """Write multiple DPs in one frame."""
        self._require_paired()
        await self._request(self._session.build_dp_write(dps, schema),
                            expect_code=FRM_DP_WRITE, timeout=RESPONSE_TIMEOUT)

    async def query_dps(self, timeout: float = RESPONSE_TIMEOUT) -> List[DpBean]:
        """Query current DP values from the device."""
        self._require_paired()
        frame = await self._request(self._session.build_dp_query(),
                                    expect_code=FRM_DP_QUERY, timeout=timeout)
        return frame.dps

    def on_dps(self, listener: Callable[[List[DpBean]], None]) -> None:
        """Register a listener for unsolicited DP reports from the device."""
        self._dp_listeners.append(listener)

    # ── transport internals ──────────────────────────────────────────────────
    async def _write(self, packets: List[bytes]) -> None:
        for pkt in packets:
            await self._client.write_gatt_char(CHAR_UUID_WRITE, pkt, response=False)

    async def _request(self, packets: List[bytes], expect_code: int,
                       timeout: float) -> ParsedFrame:
        """
        Send a request and await its response.

        We match the response by the request `code` (the device echoes it with
        the 0x8000 response bit set); the session assigns sequence numbers but
        firmware ack semantics vary, so code-matching is the robust path.
        """
        loop = asyncio.get_running_loop()
        fut: "asyncio.Future[ParsedFrame]" = loop.create_future()
        self._pending_by_code[expect_code] = fut
        try:
            await self._write(packets)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_by_code.pop(expect_code, None)

    def _on_notify(self, _sender, data: bytearray) -> None:
        if self._session is None:
            return
        try:
            frame = self._session.feed(bytes(data))
        except Exception as exc:
            log.warning("Failed to parse notification %s: %s", bytes(data).hex(), exc)
            return
        if frame is None:
            return  # more fragments expected

        # Resolve a pending request waiting on this code.
        code = frame.request_code if frame.is_response else frame.code
        fut = self._pending_by_code.get(code)
        if fut is not None and not fut.done():
            fut.set_result(frame)

        # Surface DP reports: query responses, or unsolicited status pushes.
        carries_dps = bool(frame.data) and (
            code in (FRM_DP_QUERY, FRM_DP_WRITE) or not frame.is_response
        )
        if carries_dps and self._dp_listeners:
            try:
                dps = frame.dps
            except Exception:
                dps = []
            for listener in self._dp_listeners:
                try:
                    listener(dps)
                except Exception:
                    log.exception("DP listener raised")

    def _require_paired(self) -> None:
        if not self._connected:
            raise RuntimeError("not connected")
        if not self._paired:
            raise RuntimeError("not paired; call connect() / handshake() first")

    # ── convenience ──────────────────────────────────────────────────────────
    async def turn_on(self, dp_id: int = 1) -> None:
        await self.set_dp(dp_id, True)

    async def turn_off(self, dp_id: int = 1) -> None:
        await self.set_dp(dp_id, False)

    async def set_brightness(self, value: int, dp_id: int = 2) -> None:
        await self.set_dp(dp_id, max(0, min(1000, int(value))))

    async def __aenter__(self) -> "OlightDevice":
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.disconnect()
