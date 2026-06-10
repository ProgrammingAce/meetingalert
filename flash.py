#!/usr/bin/env python3
"""Flash a Sphere on/off or between two colors.

Usage:
    python3 flash.py                          # default: first device, on/off, 5 flashes
    python3 flash.py --dst my-lamp            # target a different sphere
    python3 flash.py --colors red blue        # alternate red/blue, 5 times each
    python3 flash.py --colors red blue green  # cycle through 3 colors
    python3 flash.py --count 10               # more flashes
    python3 flash.py --speed fast             # 200ms per state
"""
import argparse
import asyncio
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from olight_ble.mesh import OlightMesh, COLORS
from olight_home import HOME

DEFAULT_TARGET = HOME.devices[0].name if HOME.devices else None

SPEEDS = {"fast": 0.2, "normal": 0.5, "slow": 1.0}


def _target(s):
    try:
        return int(s, 0)
    except ValueError:
        return s


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dst", type=_target, default=DEFAULT_TARGET)
    ap.add_argument("--colors", nargs="*", default=None,
                    help="alternate between these colors (default: on/off flash)")
    ap.add_argument("--count", type=int, default=5, help="number of flashes/cycles")
    ap.add_argument("--speed", choices=SPEEDS, default="normal")
    args = ap.parse_args()

    if args.dst is None:
        raise SystemExit("no devices configured in olight_home.py; use --dst <addr>")

    if args.colors:
        for c in args.colors:
            if c.lower() not in COLORS:
                raise SystemExit(f"unknown color {c!r}; known: {', '.join(COLORS)}")

    mesh = OlightMesh(HOME)
    await mesh.connect()
    try:
        if args.colors:
            colors = [c.lower() for c in args.colors]
            for i in range(args.count):
                for color in colors:
                    print(f"  [{i+1}] {color}...", end=" ", flush=True)
                    await mesh.set_color(args.dst, color, confirm=False)
                    print("sent")
                    await asyncio.sleep(SPEEDS[args.speed])
            print("done")
        else:
            for i in range(args.count):
                for state in [True, False]:
                    label = "on" if state else "off"
                    print(f"  [{i+1}] {label}...", end=" ", flush=True)
                    await mesh.set_power(args.dst, state, confirm=False)
                    print("sent")
                    await asyncio.sleep(SPEEDS[args.speed])
            print("done")
    finally:
        await mesh.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
