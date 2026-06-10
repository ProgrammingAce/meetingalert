#!/usr/bin/env python3
"""
Diagnostic: enumerate this mesh's proxy nodes and probe reachability (read-only).

1. Scan for Mesh Proxy (0x1828) advertisers and flag the ones whose advertised
   Network ID belongs to our mesh, sorted by signal strength.
2. Connect to the strongest, then read OnOff + HSL state from each configured
   device (no state is changed).
"""
import asyncio
import logging

from bleak import BleakScanner
from olight_ble.mesh.proxy import PROXY_SERVICE
from olight_ble import OlightMesh
from olight_home import HOME


async def scan():
    netid = HOME.context().network_id
    print(f"our NetworkID = {netid.hex()}")
    found = {}

    def cb(d, adv):
        for u, v in (adv.service_data or {}).items():
            if "1828" in str(u).lower():
                found[d.address] = (adv.rssi, d.name, bytes(v),
                                    bytes(v)[1:9] == netid)

    sc = BleakScanner(detection_callback=cb, service_uuids=[PROXY_SERVICE])
    await sc.start(); await asyncio.sleep(8.0); await sc.stop()
    if not found:
        print("NO proxy nodes seen (phone holding the link, or lamps off/out of range?)")
        return False
    for addr, (rssi, name, sd, mine) in sorted(found.items(), key=lambda x: -x[1][0]):
        print(f"  {addr}  rssi={rssi}  name={name!r}  sd={sd.hex()}  "
              f"{'<== OURS' if mine else ''}")
    return any(v[3] for v in found.values())


async def main():
    logging.basicConfig(level=logging.WARNING)
    print("scanning 8s for mesh proxy advertisers...\n")
    if not await scan():
        print("\nNo advertiser from our mesh — nothing to probe.")
        return

    print("\nconnecting to strongest proxy and probing each device...")
    async with OlightMesh(HOME) as mesh:
        for dev in HOME.devices:
            power = await mesh.get_power(dev.name, timeout=2.0)
            hsl = await mesh.get_hsl(dev.name, timeout=2.0)
            if hsl is None and power is None:
                print(f"  {dev.name:>10} (0x{dev.address:04x}): no reply")
            else:
                p = "on" if power else "off" if power is not None else "?"
                h = f"hue={hsl.hue:#06x} (~{hsl.hue_degrees}°)" if hsl else "hsl=?"
                print(f"  {dev.name:>10} (0x{dev.address:04x}): power={p}  {h}")


if __name__ == "__main__":
    asyncio.run(main())
