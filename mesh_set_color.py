#!/usr/bin/env python3
"""
Set an Olight Sphere's color over its existing SIG mesh, from this Mac.

Thin CLI over the olight_ble.mesh API (the logic lives in the library now).

Usage:
    python mesh_set_color.py green                 # default target: first device
    python mesh_set_color.py green --dst my-lamp
    python mesh_set_color.py --hue 0x5333          # raw 16-bit hue
    python mesh_set_color.py green --address <BLE-UUID>   # pin the proxy node
    python mesh_set_color.py --identify            # cycle all lamps to distinct
                                                   # colors to map name↔lamp

IMPORTANT: disconnect the phone/app first (close the Olight app or turn off the
phone's Bluetooth) so this client can take a node's single proxy connection.
"""
import argparse
import asyncio
import itertools
import logging

from olight_ble.mesh import COLORS
from olight_home import HOME

DEFAULT_TARGET = HOME.devices[0].name if HOME.devices else None
IDENTIFY_PALETTE = ["red", "blue", "green", "purple", "yellow", "cyan"]


def _target(s):
    try:
        return int(s, 0)
    except ValueError:
        return s


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("color", nargs="?", default="green")
    ap.add_argument("--hue", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--sat", type=lambda x: int(x, 0), default=0xFFFF)
    ap.add_argument("--lightness", type=lambda x: int(x, 0), default=0x8000)
    ap.add_argument("--dst", type=_target, default=DEFAULT_TARGET,
                    help="device name or unicast address (e.g. my-lamp or 0x0018); "
                         "default: first device in olight_home.py")
    ap.add_argument("--address", default=None, help="BLE address/UUID of the proxy node")
    ap.add_argument("--identify", action="store_true",
                    help="cycle every lamp to a distinct color to map name↔lamp")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if args.dst is None:
        raise SystemExit("no devices configured in olight_home.py; use --dst <addr>")

    from olight_ble import OlightMesh
    mesh = OlightMesh(HOME)
    await mesh.connect(address=args.address)
    try:
        if args.identify:
            for dev, color in zip(HOME.devices, itertools.cycle(IDENTIFY_PALETTE)):
                st = await mesh.set_color(dev.name, color)
                print(f"{dev.name:>10} -> {color:<7} {'(confirmed)' if st else '(no reply)'}")
            return

        if args.hue is not None:
            st = await mesh.set_hsl(args.dst, hue=args.hue, saturation=args.sat,
                                    lightness=args.lightness)
            label = f"hue={args.hue:#06x}"
        else:
            if args.color.lower() not in COLORS:
                raise SystemExit(f"unknown color {args.color!r}; known: {', '.join(COLORS)}")
            st = await mesh.set_color(args.dst, args.color, lightness=args.lightness)
            label = args.color
        if st:
            print(f"✅ {args.dst}: set {label} — device reports "
                  f"hue={st.hue:#06x} (~{st.hue_degrees}°) sat={st.saturation:#06x}")
        else:
            print(f"⚠️ {args.dst}: set {label} sent but no status came back "
                  "(weak link? try --address or move closer)")
    finally:
        await mesh.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
