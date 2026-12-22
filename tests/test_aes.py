import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag, InvalidSignature

from aes_module import encrypt_file, decrypt_file


class TestAES(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)

        self.source = self.base / "source.txt"
        self.encrypted = self.base / "encrypted.aes"
        self.restored = self.base / "restored.txt"

        self.password = "TestPassword_2026!"
        self.content = b"AES automatic testing data."

        self.source.write_bytes(self.content)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_gcm_roundtrip(self):
        encrypt_file(self.source, self.encrypted, self.password, "GCM")
        decrypt_file(self.encrypted, self.restored, self.password)
        self.assertEqual(self.restored.read_bytes(), self.content)

    def test_cbc_roundtrip(self):
        encrypt_file(self.source, self.encrypted, self.password, "CBC")
        decrypt_file(self.encrypted, self.restored, self.password)
        self.assertEqual(self.restored.read_bytes(), self.content)

    def test_gcm_wrong_password(self):
        encrypt_file(self.source, self.encrypted, self.password, "GCM")

        with self.assertRaises(InvalidTag):
            decrypt_file(self.encrypted, self.restored, "WrongPassword")

        self.assertFalse(self.restored.exists())

    def test_cbc_wrong_password(self):
        encrypt_file(self.source, self.encrypted, self.password, "CBC")

        with self.assertRaises(InvalidSignature):
            decrypt_file(self.encrypted, self.restored, "WrongPassword")

        self.assertFalse(self.restored.exists())

    def test_gcm_tampering(self):
        encrypt_file(self.source, self.encrypted, self.password, "GCM")

        data = bytearray(self.encrypted.read_bytes())
        data[-1] ^= 1
        self.encrypted.write_bytes(data)

        with self.assertRaises(InvalidTag):
            decrypt_file(self.encrypted, self.restored, self.password)

        self.assertFalse(self.restored.exists())

    def test_cbc_tampering(self):
        encrypt_file(self.source, self.encrypted, self.password, "CBC")

        data = bytearray(self.encrypted.read_bytes())
        data[-1] ^= 1
        self.encrypted.write_bytes(data)

        with self.assertRaises(InvalidSignature):
            decrypt_file(self.encrypted, self.restored, self.password)

        self.assertFalse(self.restored.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
