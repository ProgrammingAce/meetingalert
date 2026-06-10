"""
olight_ble.mesh — control Olight Sphere lamps over their Bluetooth SIG-Mesh.

High-level API (what most apps want):
    from olight_ble.mesh import OlightMesh, MeshConfig, Device

Low-level building blocks (crypto/transport, validated against the mesh spec
and the app's captured traffic):
    from olight_ble.mesh import MeshContext, MeshProxyClient, find_proxy
"""
from .controller import OlightMesh, MeshConfig, Device, HslStatus
from .network import (
    MeshContext, COLORS,
    light_hsl_set, light_hsl_get, generic_onoff_set, generic_onoff_get,
    split_opcode, parse_hsl_status, parse_onoff_status,
)
from .proxy import MeshProxyClient, find_proxy

__all__ = [
    "OlightMesh", "MeshConfig", "Device", "HslStatus",
    "MeshContext", "MeshProxyClient", "find_proxy", "COLORS",
    "light_hsl_set", "light_hsl_get", "generic_onoff_set", "generic_onoff_get",
    "split_opcode", "parse_hsl_status", "parse_onoff_status",
]
