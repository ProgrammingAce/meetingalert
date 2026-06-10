"""
High-level Olight SIG-Mesh control — the public API for other apps.

These Olight Sphere lamps are Bluetooth SIG-Mesh devices controlled with the
standard Light HSL / Generic OnOff models over a GATT-proxy connection, using
your mesh's NetKey/AppKey.

The library holds NO secrets: you supply the keys and device map via `MeshConfig`.

Example
-------
    import asyncio
    from olight_ble import MeshConfig, Device, OlightMesh

    cfg = MeshConfig(
        net_key="00112233445566778899aabbccddeeff",   # example
        app_key="ffeeddccbbaa99887766554433221100",   # example
        devices=[Device("living-room", 0x0030)],
    )

    async def main():
        async with OlightMesh(cfg) as mesh:     # turn phone Bluetooth OFF first
            await mesh.set_color("living-room", "green")
            print(await mesh.get_hsl("living-room"))

    asyncio.run(main())
"""
from binascii import unhexlify
from dataclasses import dataclass, field
from typing import Optional, Union

from . import network as N
from .network import MeshContext, COLORS
from .proxy import MeshProxyClient


def _as_bytes(v: Union[bytes, bytearray, str]) -> bytes:
    return v if isinstance(v, (bytes, bytearray)) else unhexlify(v)


@dataclass
class Device:
    """A controllable node. `address` is the SIG-mesh unicast address."""
    name: str
    address: int
    mac: str = ""
    dev_id: str = ""
    local_key: str = ""


@dataclass
class MeshConfig:
    """Everything needed to drive a mesh. Keys accept hex str or raw bytes."""
    net_key: Union[bytes, str]
    app_key: Union[bytes, str]
    iv_index: int = 0
    src: int = 0x7FF0                      # our source unicast (≠ the app's 0x6005)
    devices: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "MeshConfig":
        return cls(
            net_key=d["net_key"], app_key=d["app_key"],
            iv_index=d.get("iv_index", 0), src=d.get("src", 0x7FF0),
            devices=[Device(**x) if isinstance(x, dict) else x
                     for x in d.get("devices", [])],
        )

    def context(self) -> MeshContext:
        return MeshContext(net_key=_as_bytes(self.net_key),
                           app_key=_as_bytes(self.app_key),
                           iv_index=self.iv_index)


@dataclass
class HslStatus:
    lightness: int
    hue: int
    saturation: int

    @property
    def hue_degrees(self) -> int:
        return self.hue * 360 // 0x10000


class OlightMesh:
    """A connected controller for one mesh. Use as an async context manager."""

    def __init__(self, config: MeshConfig):
        self.config = config
        self.ctx = config.context()
        self._by_name = {d.name: d for d in config.devices}
        self._client: Optional[MeshProxyClient] = None
        self._tid = 0

    # ── connection lifecycle ────────────────────────────────────────────────
    async def connect(self, address: str = None, timeout: float = 15.0):
        """Connect through the strongest proxy in this mesh (or a specific BLE
        `address`). Turn the phone's Bluetooth off first — a node accepts only
        one proxy connection."""
        self._client = MeshProxyClient(self.ctx, src=self.config.src, address=address)
        await self._client.connect(timeout=timeout)
        return self

    async def disconnect(self):
        if self._client:
            await self._client.disconnect()
            self._client = None

    async def __aenter__(self):
        return await self.connect()

    async def __aexit__(self, *exc):
        await self.disconnect()

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    # ── helpers ──────────────────────────────────────────────────────────────
    def _addr(self, target: Union[int, str]) -> int:
        if isinstance(target, int):
            return target
        dev = self._by_name.get(target)
        if dev is None:
            raise KeyError(f"unknown device {target!r}; known: "
                           f"{', '.join(self._by_name) or '(none configured)'}")
        return dev.address

    def _next_tid(self) -> int:
        self._tid = (self._tid + 1) & 0xFF
        return self._tid

    def _require(self) -> MeshProxyClient:
        if not self._client:
            raise RuntimeError("not connected — call connect() or use 'async with'")
        return self._client

    @staticmethod
    def colors() -> list:
        """Names accepted by set_color()."""
        return list(COLORS)

    # ── control ────────────────────────────────────────────────────────────
    async def set_hsl(self, target: Union[int, str], hue: int, saturation: int = 0xFFFF,
                      lightness: int = 0x8000, *, tid: int = None,
                      confirm: bool = True, repeats: int = 4,
                      timeout: float = 3.0) -> Optional[HslStatus]:
        """Set a node's color via Light HSL. With confirm=True, reads the node's
        HSL Status back and returns it (None if no reply); otherwise returns None."""
        cli = self._require()
        dst = self._addr(target)
        msg = N.light_hsl_set(hue=hue, sat=saturation, lightness=lightness,
                              tid=self._next_tid() if tid is None else tid)
        if not confirm:
            await cli.send_access(dst, msg, repeats=repeats)
            return None
        res = await cli.request(dst, msg, N.LIGHT_HSL_STATUS,
                                repeats=repeats, timeout=timeout)
        if res is None:
            return None
        return HslStatus(*N.parse_hsl_status(res[1]))

    async def set_color(self, target: Union[int, str], color: str, **kw) -> Optional[HslStatus]:
        """Set a named color (see colors()). 'white' uses saturation 0."""
        key = color.lower()
        if key not in COLORS:
            raise ValueError(f"unknown color {color!r}; known: {', '.join(COLORS)}")
        sat = 0 if key == "white" else kw.pop("saturation", 0xFFFF)
        return await self.set_hsl(target, hue=COLORS[key], saturation=sat, **kw)

    async def set_power(self, target: Union[int, str], on: bool, *, tid: int = None,
                       confirm: bool = True, repeats: int = 4,
                       timeout: float = 3.0) -> Optional[bool]:
        """Turn a node on/off via Generic OnOff. Returns the reported state when
        confirm=True (None if no reply)."""
        cli = self._require()
        dst = self._addr(target)
        msg = N.generic_onoff_set(on, tid=self._next_tid() if tid is None else tid)
        if not confirm:
            await cli.send_access(dst, msg, repeats=repeats)
            return None
        res = await cli.request(dst, msg, N.GENERIC_ONOFF_STATUS,
                                repeats=repeats, timeout=timeout)
        return None if res is None else N.parse_onoff_status(res[1])

    async def get_hsl(self, target: Union[int, str], *,
                     timeout: float = 3.0) -> Optional[HslStatus]:
        """Read a node's current HSL state (None on timeout)."""
        cli = self._require()
        res = await cli.request(self._addr(target), N.light_hsl_get(),
                                N.LIGHT_HSL_STATUS, repeats=3, timeout=timeout)
        return None if res is None else HslStatus(*N.parse_hsl_status(res[1]))

    async def get_power(self, target: Union[int, str], *,
                       timeout: float = 3.0) -> Optional[bool]:
        """Read a node's current on/off state (None on timeout)."""
        cli = self._require()
        res = await cli.request(self._addr(target), N.generic_onoff_get(),
                                N.GENERIC_ONOFF_STATUS, repeats=3, timeout=timeout)
        return None if res is None else N.parse_onoff_status(res[1])
