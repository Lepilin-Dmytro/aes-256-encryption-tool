from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature


KEYS_DIR = Path("keys")
PRIVATE_KEY_FILE = KEYS_DIR / "private_key.pem"
PUBLIC_KEY_FILE = KEYS_DIR / "public_key.pem"


def generate_keys(password: str, key_size: int = 3072):
    if not password:
        raise ValueError("Пароль закрытого ключа не может быть пустым.")

    if key_size not in (2048, 3072, 4096):
        raise ValueError("Допустимые размеры RSA: 2048, 3072 или 4096 бит.")

    KEYS_DIR.mkdir(exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size
    )

    encrypted_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    public_key = private_key.public_key()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    PRIVATE_KEY_FILE.write_bytes(encrypted_private)
    PUBLIC_KEY_FILE.write_bytes(public_pem)

    PRIVATE_KEY_FILE.chmod(0o600)
    PUBLIC_KEY_FILE.chmod(0o644)

    return key_size


def load_private_key(password: str):
    data = PRIVATE_KEY_FILE.read_bytes()

    return serialization.load_pem_private_key(
        data,
        password=password.encode("utf-8")
    )


def load_public_key():
    data = PUBLIC_KEY_FILE.read_bytes()

    return serialization.load_pem_public_key(data)


def encrypt_text(text: str):
    public_key = load_public_key()

    ciphertext = public_key.encrypt(
        text.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext


def decrypt_text(ciphertext: bytes, password: str):
    private_key = load_private_key(password)

    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return plaintext.decode("utf-8")


def sign_data(data: bytes, password: str):
    private_key = load_private_key(password)

    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_signature(data: bytes, signature: bytes):
    public_key = load_public_key()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False
