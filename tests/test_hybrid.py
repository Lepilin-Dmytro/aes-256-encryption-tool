import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.exceptions import InvalidTag

from hybrid_module import encrypt_file, decrypt_file


class TestHybrid(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)

        self.source = self.base / "source.txt"
        self.encrypted = self.base / "encrypted.hyb"
        self.restored = self.base / "restored.txt"

        self.content = b"Hybrid AES-256 and RSA automatic test."
        self.source.write_bytes(self.content)

        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        self.public_key = self.private_key.public_key()

        self.public_patch = patch(
            "hybrid_module.load_public_key",
            return_value=self.public_key
        )
        self.private_patch = patch(
            "hybrid_module.load_private_key",
            return_value=self.private_key
        )

        self.public_patch.start()
        self.private_patch.start()

    def tearDown(self):
        self.public_patch.stop()
        self.private_patch.stop()
        self.temp_dir.cleanup()

    def test_hybrid_roundtrip(self):
        encrypt_file(self.source, self.encrypted)
        decrypt_file(self.encrypted, self.restored, "test")

        self.assertEqual(self.restored.read_bytes(), self.content)

    def test_tampered_ciphertext(self):
        encrypt_file(self.source, self.encrypted)

        data = bytearray(self.encrypted.read_bytes())
        data[-1] ^= 1
        self.encrypted.write_bytes(data)

        with self.assertRaises(InvalidTag):
            decrypt_file(self.encrypted, self.restored, "test")

        self.assertFalse(self.restored.exists())

    def test_invalid_file_format(self):
        self.encrypted.write_bytes(b"INVALID-FORMAT")

        with self.assertRaises(ValueError):
            decrypt_file(self.encrypted, self.restored, "test")

        self.assertFalse(self.restored.exists())

    def test_wrong_rsa_key_length(self):
        encrypt_file(self.source, self.encrypted)

        another_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        )

        with patch(
            "hybrid_module.load_private_key",
            return_value=another_key
        ):
            with self.assertRaises(ValueError):
                decrypt_file(
                    self.encrypted, self.restored, "test"
                )

        self.assertFalse(self.restored.exists())

    def test_truncated_file(self):
        self.encrypted.write_bytes(b"HYBRID01")

        with self.assertRaises(ValueError):
            decrypt_file(self.encrypted, self.restored, "test")

        self.assertFalse(self.restored.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
