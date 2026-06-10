# olight_ble

A Python library for controlling **Olight BLE devices** — most notably the
**Olight Sphere** lamps, which are Bluetooth **SIG-Mesh** nodes.

It implements two protocol families, both reverse-engineered and validated
against captured traffic and the published Bluetooth Mesh / Tuya specs:

1. **SIG-Mesh** (`olight_ble.mesh`) — drives the Olight Spheres via the standard
   Light HSL / Generic OnOff models over a GATT-proxy connection. **This is the
   path most users want.**
2. **Point-to-point Tuya BLE** (`OlightDevice` / `BLEScanner`) — a faithful
   implementation of the modern Tuya BLE GATT protocol, for other Tuya-based
   Olight devices.

> The library stores **no keys**. You supply your own mesh keys and device map.

## Install

```bash
pip install bleak pycryptodome cryptography
pip install -e .
```

- `bleak` — BLE transport (Linux needs BlueZ; macOS 11+).
- `pycryptodome` — AES-CBC for the Tuya point-to-point path.
- `cryptography` — AES-CMAC / AES-CCM for the SIG-Mesh path.

## Configuration

The example scripts read your mesh from `olight_home.py`, which is **gitignored**
because it holds secrets. Create it from the template:

```bash
cp olight_home.example.py olight_home.py
# then edit olight_home.py with your NetKey, AppKey, and device addresses
```

## Quick start (SIG-Mesh — Olight Sphere)

```python
import asyncio
from olight_ble import OlightMesh, MeshConfig, Device

cfg = MeshConfig(
    net_key="00112233445566778899aabbccddeeff",  # your mesh NetKey
    app_key="ffeeddccbbaa99887766554433221100",  # your mesh AppKey
    devices=[Device("living-room", 0x0030)],
)

async def main():
    async with OlightMesh(cfg) as mesh:   # turn the phone's Bluetooth OFF first
        await mesh.set_color("living-room", "green")
        print(await mesh.get_hsl("living-room"))

asyncio.run(main())
```

> A mesh node accepts only **one** proxy connection at a time — close the Olight
> app (or turn the phone's Bluetooth off) before connecting from here.

## Example scripts

| Script | What it does |
|--------|--------------|
| `mesh_set_color.py` | Set a lamp's color; `--identify` cycles each lamp to a distinct color |
| `diag_mesh.py` | Read-only: enumerate proxy nodes and probe each lamp's state |
| `flash.py` | Flash a lamp on/off or between colors |
| `set_and_verify.py` | Set a color and read the status back to confirm |
| `meeting_light.py` | Drive lamp color from your macOS calendar (countdown to the next meeting) |

All of them read your config via `from olight_home import HOME`.

## How the keys are obtained

Both protocol families need secrets that the Olight app receives from the Tuya
cloud after a device is bound to an account:

- **SIG-Mesh**: the mesh `NetKey` / `AppKey` (shared by every lamp in a home).
- **Tuya point-to-point**: the device `local_key` (16 chars) and `uuid`.

These are properties of *your own* provisioned devices. They are **not**
recoverable from the BLE advertisement alone. See `olight_ble/README.md` for the
point-to-point protocol details.

## Library layout

```
olight_ble/
├── mesh/        # SIG-Mesh control (Olight Spheres) — controller, crypto, proxy
├── protocol/    # Tuya BLE protocol (framing, DP codec, crypto, session)
├── device.py    # OlightDevice — Tuya point-to-point transport + handshake
└── scanner.py   # BLEScanner — Tuya advertisement filter
```

## License

[GNU AGPL-3.0-or-later](LICENSE).
