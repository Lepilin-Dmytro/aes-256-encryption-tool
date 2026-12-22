import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ecc_module import (
    generate_keys,
    encrypt_text,
    decrypt_text,
    sign_data,
    verify_signature,
)


class TestECC(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.keys_dir = self.base / "ecc"

        self.keys_patch = patch("ecc_module.KEYS_DIR", self.keys_dir)
        self.keys_patch.start()

        self.password = "TestECC_2026!"
        generate_keys(self.password, "P-256")

    def tearDown(self):
        self.keys_patch.stop()
        self.temp_dir.cleanup()

    def test_ecdh_aes_roundtrip(self):
        message = "ECC encryption test"
        encrypted = encrypt_text(message, "P-256")
        decrypted = decrypt_text(encrypted, self.password)

        self.assertEqual(decrypted, message)

    def test_wrong_password(self):
        encrypted = encrypt_text("Secret message", "P-256")

        with self.assertRaises(ValueError):
            decrypt_text(encrypted, "WrongPassword")

    def test_tampered_ciphertext(self):
        encrypted = bytearray(
            encrypt_text("Integrity test", "P-256")
        )
        encrypted[-1] ^= 1

        with self.assertRaises(Exception):
            decrypt_text(bytes(encrypted), self.password)

    def test_ecdsa_signature_valid(self):
        message = b"ECC digital signature test"
        signature = sign_data(message, self.password, "P-256")

        self.assertTrue(
            verify_signature(message, signature, "P-256")
        )

    def test_ecdsa_modified_message(self):
        message = b"Original message"
        signature = sign_data(message, self.password, "P-256")

        self.assertFalse(
            verify_signature(b"Modified message", signature, "P-256")
        )

    def test_ecdsa_modified_signature(self):
        message = b"Signature integrity test"
        signature = bytearray(
            sign_data(message, self.password, "P-256")
        )
        signature[-1] ^= 1

        self.assertFalse(
            verify_signature(message, bytes(signature), "P-256")
        )

    def test_all_supported_curves(self):
        for curve in ("P-256", "P-384", "P-521"):
            with self.subTest(curve=curve):
                generate_keys(self.password, curve)

                encrypted = encrypt_text(
                    "Curve test " + curve, curve
                )
                decrypted = decrypt_text(
                    encrypted, self.password
                )

                self.assertEqual(
                    decrypted, "Curve test " + curve
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
