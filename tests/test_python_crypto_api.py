"""Python E2E key registration, provider and credential API (parity with Rust/C)."""
from __future__ import annotations

import unittest

try:
    import sedsnet as seds
except Exception as exc:  # pragma: no cover - environment dependent
    seds = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None

KEY_ID = 0x7E57_0001
TEST_KEY = bytes(range(32))  # public test value


@unittest.skipIf(seds is None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
class PythonCryptoApiTests(unittest.TestCase):
    def setUp(self) -> None:
        seds.crypto_clear_provider()
        seds.crypto_clear_software_keys()

    def tearDown(self) -> None:
        seds.crypto_clear_provider()
        seds.crypto_clear_software_keys()

    def test_constants_match_rust_and_c(self) -> None:
        self.assertEqual(seds.CRYPTO_SOFTWARE_KEY_MIN_LEN, 16)
        self.assertEqual(seds.CRYPTO_SOFTWARE_KEY_SLOTS, 8)
        self.assertEqual(seds.CRYPTO_SOFTWARE_TAG_LEN, 16)
        self.assertEqual(seds.MANAGED_CREDENTIAL_LEN, 80)
        self.assertEqual((seds.E2E_PREFER_OFF, seds.E2E_PREFER_ON, seds.E2E_REQUIRE_ON), (0, 1, 2))
        self.assertEqual(
            (seds.ROUTER_E2E_DISABLED, seds.ROUTER_E2E_REQUIRED_ONLY, seds.ROUTER_E2E_PREFERRED,
             seds.ROUTER_E2E_FORCE_ALL, seds.ROUTER_E2E_DEFAULT), (0, 1, 2, 3, 255))

    def test_register_rotate_remove_software_key(self) -> None:
        self.assertFalse(seds.crypto_available())
        seds.crypto_register_software_key(KEY_ID, TEST_KEY)
        self.assertTrue(seds.crypto_software_key_registered(KEY_ID))
        self.assertTrue(seds.crypto_software_available())
        self.assertTrue(seds.crypto_available())
        ciphertext, tag = seds.crypto_seal(KEY_ID, b"\x01" * 12, b"aad", b"payload")
        self.assertEqual(len(tag), seds.CRYPTO_SOFTWARE_TAG_LEN)
        self.assertNotEqual(ciphertext, b"payload")
        self.assertEqual(seds.crypto_open(KEY_ID, b"\x01" * 12, b"aad", ciphertext, tag), b"payload")

        # Rotation replaces the key in place: old ciphertext no longer opens.
        seds.crypto_register_software_key(KEY_ID, bytearray(b"\x02" * 32))
        with self.assertRaises(RuntimeError):
            seds.crypto_open(KEY_ID, b"\x01" * 12, b"aad", ciphertext, tag)

        self.assertTrue(seds.crypto_remove_software_key(KEY_ID))
        self.assertFalse(seds.crypto_remove_software_key(KEY_ID))
        self.assertFalse(seds.crypto_software_key_registered(KEY_ID))
        with self.assertRaises(RuntimeError):
            seds.crypto_seal(KEY_ID, b"", b"", b"x")

    def test_key_validation_matches_rust_and_c(self) -> None:
        for bad in ("a" * 32, 1234, None, [0] * 32, memoryview(TEST_KEY)):
            with self.subTest(key=type(bad).__name__), self.assertRaises(TypeError):
                seds.crypto_register_software_key(KEY_ID, bad)
        with self.assertRaises(RuntimeError) as short:
            seds.crypto_register_software_key(KEY_ID, b"\x00" * (seds.CRYPTO_SOFTWARE_KEY_MIN_LEN - 1))
        self.assertIn("BadArg", str(short.exception))
        self.assertNotIn("\\x00", str(short.exception))
        for key_id in range(seds.CRYPTO_SOFTWARE_KEY_SLOTS):
            seds.crypto_register_software_key(key_id, TEST_KEY)
        with self.assertRaises(RuntimeError) as full:
            seds.crypto_register_software_key(99, TEST_KEY)
        self.assertIn("SizeMismatch", str(full.exception))
        with self.assertRaises(OverflowError):
            seds.crypto_register_software_key(-1, TEST_KEY)

    def test_python_provider_is_used_and_errors_fail_closed(self) -> None:
        calls = []

        def seal(key_id, nonce, aad, plaintext):
            calls.append(("seal", key_id))
            return bytes(b ^ 0x5A for b in plaintext), b"TAG!"

        def open_(key_id, nonce, aad, ciphertext, tag):
            calls.append(("open", key_id))
            if tag != b"TAG!":
                raise ValueError("bad tag")
            return bytes(b ^ 0x5A for b in ciphertext)

        with self.assertRaises(TypeError):
            seds.crypto_register_provider(seal, None)
        seds.crypto_register_provider(seal, open_)
        self.assertTrue(seds.crypto_provider_registered())
        self.assertTrue(seds.crypto_available())
        ciphertext, tag = seds.crypto_seal(3, b"n", b"a", b"abc")
        self.assertEqual((ciphertext, tag), (bytes(b ^ 0x5A for b in b"abc"), b"TAG!"))
        self.assertEqual(seds.crypto_open(3, b"n", b"a", ciphertext, tag), b"abc")
        with self.assertRaises(RuntimeError):
            seds.crypto_open(3, b"n", b"a", ciphertext, b"nope")
        self.assertEqual(calls[:2], [("seal", 3), ("open", 3)])

        seds.crypto_register_provider(lambda *a: "not a tuple", open_)
        with self.assertRaises(RuntimeError):
            seds.crypto_seal(3, b"", b"", b"x")
        seds.crypto_register_provider(lambda *a: (b"x" * 64, b"t"), open_)
        with self.assertRaises(RuntimeError) as oversize:
            seds.crypto_seal(3, b"", b"", b"x")
        self.assertIn("SizeMismatch", str(oversize.exception))

        seds.crypto_clear_provider()
        self.assertFalse(seds.crypto_provider_registered())
        self.assertFalse(seds.crypto_available())

    def test_router_seals_with_python_registered_key(self) -> None:
        name_ep, name_ty = "PY_CRYPTO_SINK", "PY_CRYPTO_SECRET"
        ep = seds.register_endpoint(seds.endpoint_identity(name_ep), name_ep)
        ty = seds.register_data_type(seds.data_type_identity(name_ty), name_ty, True, 4, 2, 0, [ep],
                                     e2e_encryption=seds.E2E_PREFER_OFF)
        seds.set_data_type_e2e_encryption_policy(ty, seds.E2E_REQUIRE_ON)
        self.assertEqual(seds.data_type_info(ty)["e2e_encryption"], seds.E2E_REQUIRE_ON)
        with self.assertRaises(ValueError):
            seds.set_data_type_e2e_encryption_policy(ty, 9)

        wire: list[bytes] = []
        got: list[bytes] = []
        tx = seds.Router(now_ms=lambda: 10, e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=KEY_ID)
        tx.set_sender_id("PY_CRYPTO_TX")
        tx.add_side_packed("wire", lambda frame: wire.append(bytes(frame)))
        with self.assertRaises(RuntimeError):  # RequireOn without any key fails closed
            tx.log_bytes(ty, b"\x01\x02\x03\x04")

        seds.crypto_register_software_key(KEY_ID, TEST_KEY)
        tx.log_bytes(ty, b"\x01\x02\x03\x04")
        tx.process_all_queues()
        sealed = [f for f in wire if seds.peek_header_py(f)["ty"] == ty]
        self.assertEqual(len(sealed), 1)
        self.assertNotIn(b"\x01\x02\x03\x04", sealed[0])

        rx = seds.Router(now_ms=lambda: 10, handlers=[(ep, lambda pkt: got.append(bytes(pkt.payload)), None)],
                         e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=KEY_ID)
        side = rx.add_side_packed("wire", lambda frame: None)
        rx.receive_packed_from_side(side, sealed[0])
        rx.process_all_queues()
        self.assertEqual(got, [b"\x01\x02\x03\x04"])

    def test_managed_credentials(self) -> None:
        root = b"root key material for tests only"
        cred = seds.crypto_issue_managed_credential(root, 0xAABB, 7, 11, 100, 1000, 5)
        self.assertEqual(len(cred), seds.MANAGED_CREDENTIAL_LEN)
        info = seds.crypto_verify_managed_credential(root, cred, 500)
        self.assertEqual(info, {"subject_id": 0xAABB, "key_id": 7, "epoch": 11,
                                "not_before_ms": 100, "not_after_ms": 1000, "permissions": 5})
        tampered = bytearray(cred)
        tampered[20] ^= 1
        with self.assertRaises(RuntimeError):
            seds.crypto_verify_managed_credential(root, bytes(tampered), 500)
        with self.assertRaises(RuntimeError):
            seds.crypto_verify_managed_credential(root, cred, 1001)
        with self.assertRaises(TypeError):
            seds.crypto_issue_managed_credential("root" * 8, 1, 1, 1, 0, 1, 0)


if __name__ == "__main__":
    unittest.main()
