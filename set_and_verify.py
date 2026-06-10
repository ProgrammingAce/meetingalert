#!/usr/bin/env python3
"""Set a Sphere green and read back its HSL status to confirm.

Kept as a one-shot demo; the confirm-by-read-back behaviour now lives in
OlightMesh.set_color(confirm=True), which this just exercises.
"""
import asyncio
import sys

from olight_ble import OlightMesh
from olight_home import HOME


async def main():
    if len(sys.argv) > 1:
        target = sys.argv[1]
    elif HOME.devices:
        target = HOME.devices[0].name
    else:
        raise SystemExit("no devices configured in olight_home.py; "
                         "usage: set_and_verify.py <device> [color]")
    color = sys.argv[2] if len(sys.argv) > 2 else "green"
    async with OlightMesh(HOME) as mesh:        # phone Bluetooth OFF first
        before = await mesh.get_hsl(target)
        print(f"before: {before}")
        st = await mesh.set_color(target, color)
        if st:
            print(f"✅ {target} now {color}: hue={st.hue:#06x} (~{st.hue_degrees}°) "
                  f"sat={st.saturation:#06x} L={st.lightness:#06x}")
        else:
            print("⚠️ no status reply — set may not have applied (weak link?)")


if __name__ == "__main__":
    asyncio.run(main())
