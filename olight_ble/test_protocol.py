#!/usr/bin/env python3
"""
Tests for the olight_ble protocol layer (verified against Olight2.apk).

Run: cd olight_ble && python test_protocol.py
"""

import os
import sys
import struct
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from olight_ble.protocol import (
    DpBean, DpType, parse_dps, encode_dp, encode_dps,
    TuyaFrame, crc16, md5, login_key, secret_key_for_flag,
    build_secure_packet, parse_secure_packet,
    split_packets, encode_leb128, decode_leb128, PacketReassembler,
    aes_cbc_encrypt, aes_cbc_decrypt,
    SECURITY_FLAG_LOGIN, SECURITY_FLAG_SESSION,
)
from olight_ble.protocol.session import TuyaBLESession, DeviceInfo
from olight_ble.protocol.constants import FRM_DEVICE_INFO, FRM_PAIR


class TestDp(unittest.TestCase):
    def test_bool(self):
        dp = encode_dp(1, DpType.BOOL, True)
        self.assertEqual(dp.to_bytes(), bytes([1, 1, 1, 0x01]))
        self.assertIs(DpBean.from_bytes(bytes([1, 1, 1, 0x00])).value, False)

    def test_value_is_4_byte_be(self):
        dp = encode_dp(2, DpType.VALUE, 500)
        self.assertEqual(dp.len, 4)
        self.assertEqual(dp.to_bytes(), bytes([2, 2, 4]) + struct.pack(">i", 500))
        self.assertEqual(DpBean.from_bytes(dp.to_bytes()).value, 500)

    def test_enum_is_one_byte(self):
        dp = encode_dp(7, DpType.ENUM, 3)
        self.assertEqual(dp.len, 1)
        self.assertEqual(dp.to_bytes(), bytes([7, 3, 1, 3]))

    def test_string(self):
        dp = encode_dp(10, DpType.STRING, "hi")
        self.assertEqual(dp.value, "hi")
        self.assertEqual(dp.to_bytes(), bytes([10, 4, 2]) + b"hi")

    def test_parse_multiple(self):
        blob = encode_dps({1: True, 2: 500}, {1: DpType.BOOL, 2: DpType.VALUE})
        dps = parse_dps(blob)
        self.assertEqual([(d.id, d.value) for d in dps], [(1, True), (2, 500)])


class TestCrypto(unittest.TestCase):
    def test_crc16_known_vector(self):
        # CRC-16/MODBUS of b"123456789" is 0x4B37.
        self.assertEqual(crc16(b"123456789"), 0x4B37)

    def test_login_and_keys(self):
        lk = login_key("0123456789abcdef")
        self.assertEqual(lk, b"012345")
        self.assertEqual(secret_key_for_flag(SECURITY_FLAG_LOGIN, lk), md5(lk))
        srand = bytes(range(6))
        self.assertEqual(
            secret_key_for_flag(SECURITY_FLAG_SESSION, lk, srand),
            md5(lk + srand),
        )

    def test_aes_cbc_roundtrip_with_zero_pad(self):
        key = md5(b"012345")
        iv = bytes(16)
        pt = b"hello world"  # not a multiple of 16
        ct = aes_cbc_encrypt(key, iv, pt)
        self.assertEqual(len(ct) % 16, 0)
        out = aes_cbc_decrypt(key, iv, ct)
        self.assertEqual(out[:len(pt)], pt)
        self.assertTrue(all(b == 0 for b in out[len(pt):]))  # zero padding


class TestFrame(unittest.TestCase):
    def test_frame_roundtrip(self):
        f = TuyaFrame(sn=7, ack=0, code=2, data=b"\x01\x01\x01\x01")
        raw = f.to_bytes()
        self.assertEqual(raw[:12], struct.pack(">IIHH", 7, 0, 2, 4))
        g = TuyaFrame.from_bytes(raw)
        self.assertEqual((g.sn, g.ack, g.code, g.data), (7, 0, 2, f.data))

    def test_frame_crc_detected(self):
        raw = bytearray(TuyaFrame(1, 0, 2, b"\x00").to_bytes())
        raw[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            TuyaFrame.from_bytes(bytes(raw))

    def test_secure_envelope_roundtrip(self):
        key = md5(b"012345")
        frame = TuyaFrame(1, 0, FRM_DEVICE_INFO, b"abc").to_bytes()
        blob = build_secure_packet(SECURITY_FLAG_LOGIN, key, frame)
        self.assertEqual(blob[0], SECURITY_FLAG_LOGIN)
        flag, body = parse_secure_packet(blob, key)
        self.assertEqual(flag, SECURITY_FLAG_LOGIN)
        self.assertEqual(body[:len(frame)], frame)


class TestLeb128(unittest.TestCase):
    def test_roundtrip(self):
        for n in (0, 1, 127, 128, 255, 300, 16384, 2_000_000):
            enc = encode_leb128(n)
            val, off = decode_leb128(enc)
            self.assertEqual(val, n)
            self.assertEqual(off, len(enc))

    def test_small_is_single_byte(self):
        self.assertEqual(encode_leb128(5), bytes([5]))


class TestFragmentation(unittest.TestCase):
    def test_split_reassemble_roundtrip(self):
        blob = bytes(range(256)) * 2  # 512 bytes, forces many fragments at mtu 20
        packets = split_packets(blob, mtu=20, protocol_version=3)
        self.assertGreater(len(packets), 1)

        # First fragment header: leb128(0) leb128(len) (ver<<4)
        self.assertEqual(packets[0][0], 0)
        total, off = decode_leb128(packets[0], 1)
        self.assertEqual(total, len(blob))
        self.assertEqual(packets[0][off], 3 << 4)

        rasm = PacketReassembler()
        out = None
        for p in packets:
            out = rasm.feed(p)
        self.assertEqual(out, blob)

    def test_single_fragment(self):
        blob = b"\x05hello"
        packets = split_packets(blob, mtu=247, protocol_version=2)
        self.assertEqual(len(packets), 1)
        self.assertEqual(PacketReassembler().feed(packets[0]), blob)


class TestSession(unittest.TestCase):
    @staticmethod
    def _fake_device_info() -> bytes:
        # devVer(2) protoVer(2) flag(1) isBind(1) srand(6) hwVer(2) authKey(32)
        return (bytes([1, 4]) + bytes([3, 0]) + bytes([0x00]) + bytes([1]) +
                bytes(range(6)) + bytes([1, 0]) + bytes(range(32)))

    def test_device_info_parse(self):
        info = DeviceInfo.parse(self._fake_device_info())
        self.assertEqual(info.device_version, "1.4")
        self.assertEqual(info.protocol_version, "3.0")
        self.assertTrue(info.is_bind)
        self.assertEqual(info.srand, bytes(range(6)))
        self.assertEqual(info.protocol_major, 3)

    def test_session_handshake_loopback(self):
        s = TuyaBLESession(uuid="abc123", local_key="0123456789abcdef", mtu=20)

        # Device-info request -> reassemble -> decrypt with flag-4 key.
        blob = _loopback(s.build_device_info_request())
        flag, body = parse_secure_packet(
            blob, secret_key_for_flag(SECURITY_FLAG_LOGIN, s.login_key))
        self.assertEqual(flag, SECURITY_FLAG_LOGIN)
        self.assertEqual(TuyaFrame.from_bytes(body).code, FRM_DEVICE_INFO)

        # Apply a simulated device-info response so srand becomes known.
        info = DeviceInfo.parse(self._fake_device_info())
        s.device_info, s.srand = info, info.srand

        # Pair request -> decrypt with flag-5 session key.
        blob = _loopback(s.build_pair_request())
        skey = secret_key_for_flag(SECURITY_FLAG_SESSION, s.login_key, s.srand)
        flag, body = parse_secure_packet(blob, skey)
        self.assertEqual(flag, SECURITY_FLAG_SESSION)
        frame = TuyaFrame.from_bytes(body)
        self.assertEqual(frame.code, FRM_PAIR)
        # data = uuid(16, 0xFF pad) + login_key
        self.assertEqual(frame.data[:6], b"abc123")
        self.assertEqual(frame.data[6:16], b"\xff" * 10)
        self.assertEqual(frame.data[16:], s.login_key)


def _loopback(packets):
    rasm = PacketReassembler()
    out = None
    for p in packets:
        out = rasm.feed(p)
    assert out is not None, "fragments did not reassemble"
    return out


if __name__ == "__main__":
    unittest.main(verbosity=2)
