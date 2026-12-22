import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature


CURVES = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}

KEYS_DIR = Path("keys/ecc")


def generate_keys(password: str, curve_name: str = "P-256"):
    if not password:
        raise ValueError("Пароль не может быть пустым.")

    if curve_name not in CURVES:
        raise ValueError("Допустимые кривые: P-256, P-384, P-521.")

    directory = KEYS_DIR / curve_name.lower()
    directory.mkdir(parents=True, exist_ok=True)

    private_key = ec.generate_private_key(CURVES[curve_name]())
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    private_file = directory / "private_key.pem"
    public_file = directory / "public_key.pem"

    private_file.write_bytes(private_pem)
    public_file.write_bytes(public_pem)

    private_file.chmod(0o600)
    public_file.chmod(0o644)

    return curve_name


def load_private_key(password: str, curve_name: str = "P-256"):
    path = KEYS_DIR / curve_name.lower() / "private_key.pem"

    return serialization.load_pem_private_key(
        path.read_bytes(),
        password=password.encode("utf-8")
    )


def load_public_key(curve_name: str = "P-256"):
    path = KEYS_DIR / curve_name.lower() / "public_key.pem"

    return serialization.load_pem_public_key(path.read_bytes())


def derive_shared_key(private_key, peer_public_key, salt: bytes):
    shared_secret = private_key.exchange(
        ec.ECDH(),
        peer_public_key
    )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"LR4-ECC-ECDH-AES256"
    ).derive(shared_secret)


def encrypt_text(text: str, curve_name: str = "P-256"):
    recipient_public = load_public_key(curve_name)

    ephemeral_private = ec.generate_private_key(
        CURVES[curve_name]()
    )

    salt = os.urandom(16)
    nonce = os.urandom(12)

    aes_key = derive_shared_key(
        ephemeral_private,
        recipient_public,
        salt
    )

    ephemeral_public = ephemeral_private.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    header = (
        curve_name.encode("ascii") + b"\0" +
        salt + nonce + ephemeral_public
    )

    ciphertext = AESGCM(aes_key).encrypt(
        nonce,
        text.encode("utf-8"),
        header
    )

    return header + ciphertext


def decrypt_text(data: bytes, password: str):
    parts = data.split(b"\0", 1)

    if len(parts) != 2:
        raise ValueError("Некорректный формат ECC-сообщения.")

    curve_name = parts[0].decode("ascii")

    if curve_name not in CURVES:
        raise ValueError("Неизвестная эллиптическая кривая.")

    curve = CURVES[curve_name]()

    salt = parts[1][:16]
    nonce = parts[1][16:28]
    public_length = (curve.key_size + 7) // 8 * 2 + 1

    if len(parts[1]) < 28 + public_length + 16:
        raise ValueError("Повреждённое ECC-сообщение.")

    ephemeral_bytes = parts[1][28:28 + public_length]
    ciphertext = parts[1][28 + public_length:]

    header = parts[0] + b"\0" + parts[1][:28 + public_length]

    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        curve,
        ephemeral_bytes
    )

    recipient_private = load_private_key(password, curve_name)

    aes_key = derive_shared_key(
        recipient_private,
        ephemeral_public,
        salt
    )

    plaintext = AESGCM(aes_key).decrypt(
        nonce,
        ciphertext,
        header
    )

    return plaintext.decode("utf-8")


def sign_data(data: bytes, password: str, curve_name: str = "P-256"):
    private_key = load_private_key(password, curve_name)

    return private_key.sign(
        data,
        ec.ECDSA(hashes.SHA256())
    )


def verify_signature(
    data: bytes,
    signature: bytes,
    curve_name: str = "P-256"
):
    public_key = load_public_key(curve_name)

    try:
        public_key.verify(
            signature,
            data,
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except InvalidSignature:
        return False
