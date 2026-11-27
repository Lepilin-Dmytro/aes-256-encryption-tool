import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAGIC = b"AESLAB01"
SALT_SIZE = 16
ITERATIONS = 600_000
KEY_SIZE = 64


def derive_keys(password: str, salt: bytes):
    """Генерация ключей с помощью PBKDF2."""
    if not password:
        raise ValueError("Пароль не может быть пустым")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )

    key_material = kdf.derive(password.encode("utf-8"))

    return key_material[:32], key_material[32:]


def encrypt_file(input_path, output_path, password, mode="GCM"):
    """Шифрование файла в режиме AES-GCM или AES-CBC."""

    data = Path(input_path).read_bytes()
    salt = os.urandom(SALT_SIZE)

    encryption_key, mac_key = derive_keys(password, salt)

    mode = mode.upper()

    if mode == "GCM":
        nonce = os.urandom(12)

        header = MAGIC + b"G" + salt + nonce

        encrypted = AESGCM(encryption_key).encrypt(
            nonce, data, header
        )

        result = header + encrypted

    elif mode == "CBC":
        iv = os.urandom(16)

        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(data) + padder.finalize()

        cipher = Cipher(
            algorithms.AES(encryption_key),
            modes.CBC(iv)
        )

        encryptor = cipher.encryptor()
        encrypted = encryptor.update(padded_data) + encryptor.finalize()

        header = MAGIC + b"C" + salt + iv
        content = header + encrypted

        authenticator = hmac.HMAC(mac_key, hashes.SHA256())
        authenticator.update(content)
        tag = authenticator.finalize()

        result = content + tag

    else:
        raise ValueError("Поддерживаются только режимы GCM и CBC")

    Path(output_path).write_bytes(result)

    return mode


def decrypt_file(input_path, output_path, password):
    """Расшифрование файла с проверкой целостности."""

    encrypted_data = Path(input_path).read_bytes()

    if len(encrypted_data) < 25:
        raise ValueError("Некорректный или поврежденный файл")

    if encrypted_data[:8] != MAGIC:
        raise ValueError("Неизвестный формат зашифрованного файла")

    mode = encrypted_data[8:9]
    salt = encrypted_data[9:25]

    encryption_key, mac_key = derive_keys(password, salt)

    if mode == b"G":
        if len(encrypted_data) < 8 + 1 + 16 + 12 + 16:
            raise ValueError("Файл GCM слишком короткий")

        nonce = encrypted_data[25:37]
        header = encrypted_data[:37]
        ciphertext = encrypted_data[37:]

        plaintext = AESGCM(encryption_key).decrypt(
            nonce, ciphertext, header
        )

        selected_mode = "GCM"

    elif mode == b"C":
        if len(encrypted_data) < 8 + 1 + 16 + 16 + 16 + 32:
            raise ValueError("Файл CBC слишком короткий")

        iv = encrypted_data[25:41]
        content = encrypted_data[:-32]
        received_tag = encrypted_data[-32:]

        authenticator = hmac.HMAC(mac_key, hashes.SHA256())
        authenticator.update(content)

        # Проверка целостности до расшифрования
        authenticator.verify(received_tag)

        ciphertext = encrypted_data[41:-32]

        if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
            raise ValueError("Некорректная длина данных CBC")

        cipher = Cipher(
            algorithms.AES(encryption_key),
            modes.CBC(iv)
        )

        decryptor = cipher.decryptor()
        padded_data = (
            decryptor.update(ciphertext) + decryptor.finalize()
        )

        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_data) + unpadder.finalize()

        selected_mode = "CBC"

    else:
        raise ValueError("Неизвестный режим шифрования")

    Path(output_path).write_bytes(plaintext)

    return selected_mode
