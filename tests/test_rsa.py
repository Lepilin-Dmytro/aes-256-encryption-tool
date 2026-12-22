import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rsa_module import (
    generate_keys,
    encrypt_text,
    decrypt_text,
    sign_data,
    verify_signature,
)


class TestRSA(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)

        self.private_file = self.base / "private_key.pem"
        self.public_file = self.base / "public_key.pem"

        self.private_patch = patch(
            "rsa_module.PRIVATE_KEY_FILE", self.private_file
        )
        self.public_patch = patch(
            "rsa_module.PUBLIC_KEY_FILE", self.public_file
        )

        self.private_patch.start()
        self.public_patch.start()

        self.password = "TestRSA_2026!"
        generate_keys(self.password, 2048)

    def tearDown(self):
        self.private_patch.stop()
        self.public_patch.stop()
        self.temp_dir.cleanup()

    def test_oaep_roundtrip(self):
        message = "RSA encryption test"
        encrypted = encrypt_text(message)
        decrypted = decrypt_text(encrypted, self.password)

        self.assertEqual(decrypted, message)

    def test_wrong_password(self):
        encrypted = encrypt_text("Secret message")

        with self.assertRaises(ValueError):
            decrypt_text(encrypted, "WrongPassword")

    def test_pss_signature_valid(self):
        message = b"RSA digital signature test"
        signature = sign_data(message, self.password)

        self.assertTrue(verify_signature(message, signature))

    def test_pss_modified_message(self):
        message = b"Original message"
        signature = sign_data(message, self.password)

        self.assertFalse(
            verify_signature(b"Modified message", signature)
        )

    def test_pss_modified_signature(self):
        message = b"Signature integrity test"
        signature = bytearray(sign_data(message, self.password))
        signature[-1] ^= 1

        self.assertFalse(
            verify_signature(message, bytes(signature))
        )

    def test_private_key_permissions(self):
        self.assertEqual(
            self.private_file.stat().st_mode & 0o777,
            0o600
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
