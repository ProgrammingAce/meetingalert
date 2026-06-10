"""
Minimal Bluetooth-Mesh GATT-Proxy client (bleak) for sending access messages
to a provisioned node — enough to drive an Olight Sphere on its existing mesh.

We connect to a node's Mesh Proxy Service (0x1828), then write AppKey-encrypted
access messages (Light HSL Set, etc.) addressed to a node's unicast address.

Two operational facts learned the hard way:
  * A node accepts only ONE proxy connection — disconnect the phone/app first
    (close the app or turn off the phone's Bluetooth) so this client can connect.
  * The scanner can surface several proxy advertisers; the first one is not
    necessarily the closest. Connecting through a weak/far node means writes
    silently never reach the target. `connect()` therefore selects the STRONGEST
    advertiser whose advertised Network ID matches this mesh (k3(NetKey)).
"""
import asyncio
import logging
import time

from bleak import BleakClient, BleakScanner

from .network import (
    MeshContext, encode_access, proxy_pdu, decode_network, decode_access,
    split_opcode,
)

log = logging.getLogger("olight.mesh.proxy")

PROXY_SERVICE = "00001828-0000-1000-8000-00805f9b34fb"
PROXY_DATA_IN = "00002add-0000-1000-8000-00805f9b34fb"   # write
PROXY_DATA_OUT = "00002ade-0000-1000-8000-00805f9b34fb"  # notify


async def find_proxy(network_id: bytes, timeout: float = 8.0):
    """Scan for Mesh Proxy nodes and return the strongest BLEDevice whose
    advertised Network ID matches `network_id`. Returns None if none match."""
    found = {}

    def cb(d, adv):
        for uuid, val in (adv.service_data or {}).items():
            if "1828" not in str(uuid).lower():
                continue
            v = bytes(val)
            # proxy beacon service-data: [0x00 = Network ID type][8-byte NetworkID]
            if len(v) >= 9 and v[0] == 0x00 and v[1:9] == network_id:
                prev = found.get(d.address)
                if prev is None or adv.rssi > prev[0]:
                    found[d.address] = (adv.rssi, d)

    scanner = BleakScanner(detection_callback=cb, service_uuids=[PROXY_SERVICE])
    await scanner.start()
    await asyncio.sleep(timeout)
    await scanner.stop()
    if not found:
        return None
    rssi, dev = max(found.values(), key=lambda x: x[0])
    log.info("selected proxy %s (rssi %d) of %d matching node(s)",
             getattr(dev, "address", dev), rssi, len(found))
    return dev


class MeshProxyClient:
    """A GATT-proxy connection into a provisioned mesh.

    Decodes incoming Network PDUs and exposes both a fire-and-forget
    `send_access()` and a `request()` that waits for a matching status reply.
    """

    def __init__(self, ctx: MeshContext, src: int, address: str = None):
        self.ctx = ctx
        self.src = src
        self.address = address
        self._client = None
        self._data_in = None
        self._data_out = None
        # Seed SEQ from the clock so re-runs don't trip the nodes' replay
        # protection (SEQ must only ever increase per src until the IV index
        # bumps). Limitations: the 24-bit mask wraps every ~194 days, and a
        # re-run that starts within N seconds of a run that sent N+ messages
        # can still collide. Persist the last SEQ yourself if you need better.
        self._seq = int(time.time()) & 0x00FFFFFF
        # opcode -> list[Future]; resolved with (src_int, params) on a match
        self._waiters: dict[int, list] = {}

    async def connect(self, timeout: float = 15.0):
        dev = self.address
        if dev is None:
            log.info("scanning for the strongest proxy node in our mesh...")
            dev = await find_proxy(self.ctx.network_id, timeout=timeout)
            if not dev:
                raise RuntimeError(
                    "no Mesh Proxy node from this mesh is advertising "
                    "(is the phone/app still connected, or the lamp powered off?)")
        self._client = BleakClient(dev, timeout=timeout)
        await self._client.connect()
        # 0x2add/0x2ade also appear under other services on these devices, so
        # resolve the chars from the Mesh Proxy Service (0x1828) explicitly.
        svc = self._client.services.get_service(PROXY_SERVICE)
        if svc is None:
            raise RuntimeError("Mesh Proxy Service 0x1828 not present")
        self._data_in = svc.get_characteristic(PROXY_DATA_IN)
        self._data_out = svc.get_characteristic(PROXY_DATA_OUT)
        await self._client.start_notify(self._data_out, self._on_notify)
        log.info("connected to proxy %s", getattr(dev, "address", dev))

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    def _on_notify(self, _sender, data: bytearray):
        b = bytes(data)
        if not b or (b[0] & 0x3F) != 0:          # only network PDUs (type 0)
            return
        try:
            src, dst, seq, ctl, ttl, lower = decode_network(self.ctx, b[1:])
            if ctl:
                return
            acc = decode_access(self.ctx, src, dst, seq, lower)
        except Exception:
            return
        opcode, params = split_opcode(acc)
        src_int = int.from_bytes(src, "big")
        log.debug("rx from %#06x: opcode=%#06x params=%s", src_int, opcode, params.hex())
        for fut in self._waiters.pop(opcode, []):
            if not fut.done():
                fut.set_result((src_int, params))

    async def send_access(self, dst: int, access: bytes, ttl: int = 8,
                          repeats: int = 1, gap: float = 0.15):
        """Encode + send an access message to `dst` (repeats for BLE reliability)."""
        for _ in range(repeats):
            self._seq = (self._seq + 1) & 0x00FFFFFF
            pdu = encode_access(self.ctx, self.src, dst, self._seq, access, ttl=ttl)
            await self._client.write_gatt_char(self._data_in, proxy_pdu(pdu), response=False)
            await asyncio.sleep(gap)

    async def request(self, dst: int, access: bytes, resp_opcode: int,
                      ttl: int = 8, repeats: int = 3, gap: float = 0.15,
                      timeout: float = 3.0):
        """Send `access` and wait for the next reply with `resp_opcode`.

        Returns (src_int, params) or None on timeout. `src` is whichever node
        replied — for a unicast `dst` that is the target node.
        """
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        self._waiters.setdefault(resp_opcode, []).append(fut)
        try:
            await self.send_access(dst, access, ttl=ttl, repeats=repeats, gap=gap)
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            waiters = self._waiters.get(resp_opcode)
            if waiters and fut in waiters:
                waiters.remove(fut)

    async def disconnect(self):
        if self._client:
            try:
                if self._data_out is not None:
                    await self._client.stop_notify(self._data_out)
            except Exception:
                pass
            await self._client.disconnect()
            self._client = None
