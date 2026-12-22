import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from rsa_module import load_public_key, load_private_key


MAGIC = b"HYBRID01"


def encrypt_file(input_path, output_path):
    data = Path(input_path).read_bytes()

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    public_key = load_public_key()

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    header = MAGIC + struct.pack(">H", len(encrypted_key)) + nonce

    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        data,
        header
    )

    Path(output_path).write_bytes(
        header + encrypted_key + ciphertext
    )


def decrypt_file(input_path, output_path, password):
    data = Path(input_path).read_bytes()

    if len(data) < 22 or data[:8] != MAGIC:
        raise ValueError("Некорректный формат гибридного файла.")

    key_length = struct.unpack(">H", data[8:10])[0]
    nonce = data[10:22]

    if key_length == 0 or key_length > 1024:
        raise ValueError("Некорректная длина RSA-ключа.")

    if len(data) < 22 + key_length + 16:
        raise ValueError("Повреждённый или неполный файл.")

    header = data[:22]
    encrypted_key = data[22:22 + key_length]
    ciphertext = data[22 + key_length:]

    private_key = load_private_key(password)

    expected_length = private_key.key_size // 8

    if key_length != expected_length:
        raise ValueError(
            "Длина зашифрованного ключа не соответствует RSA-ключу."
        )

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    if len(aes_key) != 32:
        raise ValueError("Некорректный AES-ключ.")

    plaintext = AESGCM(aes_key).decrypt(
        nonce,
        ciphertext,
        header
    )

    Path(output_path).write_bytes(plaintext)
