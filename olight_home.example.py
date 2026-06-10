"""
Your mesh configuration — TEMPLATE.

Copy this to `olight_home.py` and fill in your own mesh keys and device
addresses, then the example scripts (mesh_set_color.py, diag_mesh.py,
flash.py, meeting_light.py) will `from olight_home import HOME`.

`olight_home.py` is gitignored on purpose: it holds secrets and never belongs
in version control. This library itself stores no keys.

Where the values come from
--------------------------
- net_key / app_key : your SIG-mesh NetKey and AppKey (32 hex chars each).
- device address    : each lamp's mesh unicast address (e.g. 0x0030).
- src               : the source unicast this controller transmits from; pick
                      one that does not collide with the phone/app's address.

These are recovered from your own provisioned mesh; see the project README for
how the protocol works. They are not shipped with the library.
"""
from olight_ble import MeshConfig, Device

HOME = MeshConfig(
    net_key="00112233445566778899aabbccddeeff",   # <-- your 32-hex NetKey
    app_key="ffeeddccbbaa99887766554433221100",   # <-- your 32-hex AppKey
    iv_index=0,
    src=0x7FF0,                                    # controller source unicast
    devices=[
        # Device("name", <unicast addr>, mac="...", dev_id="...", local_key="...")
        Device("living-room", 0x0030),
        # add the rest of your lamps here
    ],
)
