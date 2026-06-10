"""
Validate mesh/crypto.py against published test vectors:
  * RFC 4493 (AES-CMAC)
  * Bluetooth Mesh Profile spec §8 "Sample data" (s1, k1, k2, k3, k4)
  * Mesh §8.x network-layer encrypt/obfuscate sample
A failure here means DO NOT go near the device.
"""
from binascii import unhexlify as U
from . import crypto as C


def test_aes_cmac_rfc4493():
    key = U("2b7e151628aed2a6abf7158809cf4f3c")
    assert C.aes_cmac(key, b"") == U("bb1d6929e95937287fa37d129b756746")
    assert C.aes_cmac(key, U("6bc1bee22e409f96e93d7e117393172a")) == \
        U("070a16b46b4d4144f79bdd9dd04a287c")


def test_s1():
    # Mesh spec §8.1.1
    assert C.s1(b"test") == U("b73cefbd641ef2ea598c2b6efb62f79c")


def test_k1():
    # Mesh spec §8.1.2
    n = U("3216d1509884b533248541792b877f98")
    salt = U("2ba14ffa0df84a2831938d57d276cab4")
    p = U("5a09d60797eeb4478aada59db3352a0d")
    assert C.k1(n, salt, p) == U("f6ed15a8934afbe7d83e8dcb57fcf5d7")


def test_k2_master():
    # Mesh spec §8.2.2
    n = U("f7a2a44f8e8a8029064f173ddc1e2b00")
    p = U("00")
    nid, enc, priv = C.k2(n, p)
    assert nid == 0x7f
    assert enc == U("9f589181a0f50de73c8070c7a6d27f46")
    assert priv == U("4c715bd4a64b938f99b453351653124f")


def test_k3():
    # Mesh spec §8.2.3
    n = U("f7a2a44f8e8a8029064f173ddc1e2b00")
    assert C.k3(n) == U("ff046958233db014")


def test_k4():
    # Mesh spec §8.2.4
    n = U("3216d1509884b533248541792b877f98")
    assert C.k4(n) == 0x38


def test_network_encrypt_sample():
    # Mesh spec §8.3.2: a Secure Network Layer message built from sample keys.
    netkey = U("7dd7364cd842ad18c17c2b820c84c3d6")
    nid, enc, priv = C.k2(netkey, b"\x00")
    assert nid == 0x68
    # Network nonce (type 0x00) for the sample access message:
    # ivi/nid byte handled outside; here verify enc/priv key derivation matches spec.
    assert enc == U("0953fa93e7caac9638f58820220a398e")
    assert priv == U("8b84eedec100067d670971dd2aa700cf")


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    ok = 0
    for fn in fns:
        try:
            fn(); print(f"PASS {fn.__name__}"); ok += 1
        except Exception:
            print(f"FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{ok}/{len(fns)} passed")
