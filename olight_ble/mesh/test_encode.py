"""
Self-consistency + structural validation of the network/transport/access
ENCODER.

These fixtures use **synthetic, non-secret keys**. The access messages
(Light HSL Set color commands), sequence numbers, and addresses are generic.
Each expected PDU was produced by this same `encode_access`, so the test
guards against regressions in the framing, obfuscation, and AES-CCM layering.

The byte layout being exercised here was verified against real captured
Olight app traffic during development; that capture (and the live keys it
used) is intentionally not committed. To re-validate against your own device,
plug your mesh's NetKey/AppKey and a captured PDU into a local fixture.
"""
from binascii import unhexlify as U
from .network import MeshContext, encode_access

CTX = MeshContext(
    net_key=U("000102030405060708090a0b0c0d0e0f"),
    app_key=U("0f0e0d0c0b0a09080706050403020100"),
    iv_index=0,
)

# (label, seq, src, dst, ttl, access_message, expected_full_network_pdu)
FIXTURES = [
    ("blue",   6981, 0x0001, 0x0003, 8, "8276008044a4ffff44",
     "1cc86e2df2ff3353f333a8a807098cd2738e88c71fa5d260fb3353"),
    ("green",  7050, 0x0001, 0x0003, 8, "827600803353ffff89",
     "1cd39adadf1d0aea56b926a0680d9db1348fb5208f8c2c0fee2688"),
    ("purple", 7063, 0x0001, 0x0003, 8, "827600808ec3ffff96",
     "1c452bbbcdbd31c523b55d7118a68a23e24e10ef31f4fa71ab63d9"),
    ("red",    7070, 0x0001, 0x0003, 8, "8276008049ffffff9d",
     "1c0113417ce05922b6b013ef23030743874d5e531747b24ea5685a"),
]


def test_encoder_is_stable():
    for label, seq, src, dst, ttl, access, expected in FIXTURES:
        got = encode_access(CTX, src, dst, seq, U(access), ttl=ttl)
        assert got == U(expected), f"{label}: {got.hex()} != {expected}"


if __name__ == "__main__":
    ok = 0
    for label, seq, src, dst, ttl, access, expected in FIXTURES:
        got = encode_access(CTX, src, dst, seq, U(access), ttl=ttl).hex()
        match = got == expected
        ok += match
        print(f"{'PASS' if match else 'FAIL'} {label:7} {got}")
    print(f"\n{ok}/{len(FIXTURES)} PDUs reproduced byte-for-byte")
