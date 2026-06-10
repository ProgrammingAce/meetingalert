# olight_ble

Python library for the BLE protocol used by the Olight2 app (Olight Sphere and
other Tuya-based Olight devices).

Olight devices speak the **standard modern Tuya BLE protocol** (ThingClips
SDK). This library was verified line-by-line against the decompiled
`Olight2.apk` — the framing, key derivation, CRC, and handshake all match the
app's `com.thingclips.sdk.bluetooth` implementation.

## What's implemented

- GATT over the Tuya **0x1910** service (write `0x2B11`, notify `0x2B10`)
- The `device-info → pair` handshake (session-key negotiation from `srand`)
- DP read/write (`FRM_DP_WRITE` / `FRM_DP_QUERY`)
- Full transport: LEB128 fragmentation, `flag|iv|AES-128-CBC` envelope,
  `sn|ack|code|len|data|crc16` frames

## Install

```bash
pip install bleak pycryptodome cryptography
pip install -e .
```

> **Note:** this page documents the **point-to-point Tuya BLE** path. The Olight
> Spheres are SIG-Mesh devices — see the top-level [README](../README.md) and
> `olight_ble.mesh` for those.

## You need two cloud secrets

Exactly like the app, pairing requires two values issued by the Tuya cloud
after the device is bound to a Tuya account:

- **`local_key`** — the 16-char device key (the login key is its first 6 bytes)
- **`uuid`** — the Tuya device UUID

These come from the Tuya IoT platform (device details / "factory infos" API) or
from the app's stored data. They are **not** recoverable from the BLE
advertisement alone — the advertised payload is AES-CCM protected.

## Quick start

```python
import asyncio
from olight_ble import BLEScanner, OlightDevice

async def main():
    devices = await BLEScanner().scan(timeout=8)
    dev = OlightDevice(
        devices[0],
        local_key="xxxxxxxxxxxxxxxx",   # from Tuya cloud
        uuid="xxxxxxxxxxxxxxxx",        # from Tuya cloud
    )
    await dev.connect()                 # connect + device-info + pair
    print(dev.device_info)

    await dev.turn_on()
    await dev.set_brightness(500)       # 0..1000
    for dp in await dev.query_dps():
        print(dp.id, dp.value)

    await dev.disconnect()

asyncio.run(main())
```

Run `python example.py` (no device needed) to see a real DP-write packet built
from scratch through every protocol layer.

## Protocol summary (verified)

| Layer | Detail |
|-------|--------|
| GATT | service `0x1910`, write `0x2B11`, notify `0x2B10` |
| Fragment | `LEB128(pkt#)` then, on pkt 0, `LEB128(total) + (proto<<4)` + chunk |
| Envelope | `flag(1) + iv(16) + AES-128-CBC/NoPadding(frame, zero-padded)` |
| Frame | `sn(4) ack(4) code(2) len(2) data crc16(2)`, big-endian |
| CRC-16 | init `0xFFFF`, poly `0xA001`, big-endian output |
| login key | `local_key[:6]` |
| key (flag 4) | `MD5(login_key)` — device-info request |
| key (flag 5) | `MD5(login_key + srand)` — normal traffic |
| Pair payload | `uuid(16, 0xFF-padded) + login_key` |

Frame-type codes: `0` device-info, `1` pair, `2` DP write, `4` DP query,
`6` reset/unbind, `12` OTA. Device→app responses set bit `0x8000`.

### DP types

| Type | Name | Wire |
|------|------|------|
| 1 | BOOL | 1 byte |
| 2 | VALUE | 4 bytes, signed, big-endian |
| 3 | ENUM | 1 byte |
| 4 | STRING | UTF-8 |
| 5 | BITMAP | 1/2/4 bytes |
| 0 | RAW | raw bytes |

DP **IDs** are product-specific (defined by the device's Tuya schema); inspect
`query_dps()` output for your model rather than assuming fixed IDs.

## Layout

```
olight_ble/
├── device.py            # OlightDevice — bleak transport + handshake
├── scanner.py           # BLEScanner — Tuya 0xFD50 advertisement filter
├── protocol/
│   ├── constants.py     # UUIDs, frame types, security flags, DP types
│   ├── crypto.py        # MD5 key derivation, AES-128-CBC, CRC-16
│   ├── frame.py         # frame body, secure envelope, fragmentation
│   ├── dp.py            # DP encode/decode
│   ├── session.py       # TuyaBLESession — keys, sequence, handshake
│   └── scan.py          # advertisement recognition
└── test_protocol.py     # protocol unit tests
```

## Caveats

- The packet `protocol_version` nibble defaults to the device's negotiated
  version (v3 → `0x30`); the OTA path in the app uses v2. This is the one field
  not 100% pinned without hardware to test against.
- `bleak` is required (Linux needs BlueZ; macOS 11+).
- OTA is out of scope for this point-to-point path. SIG-Mesh control of the
  Olight Spheres lives in `olight_ble.mesh` (see the top-level README).

## License

GNU AGPL-3.0-or-later — for interoperability. See [LICENSE](../LICENSE).
