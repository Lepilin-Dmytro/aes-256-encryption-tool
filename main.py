import logging
import subprocess
import sys
from pathlib import Path
from getpass import getpass

from aes_module import encrypt_file as aes_encrypt
from aes_module import decrypt_file as aes_decrypt

from rsa_module import (
    generate_keys as rsa_generate,
    encrypt_text as rsa_encrypt,
    decrypt_text as rsa_decrypt,
    sign_data as rsa_sign,
    verify_signature as rsa_verify
)

from hybrid_module import (
    encrypt_file as hybrid_encrypt,
    decrypt_file as hybrid_decrypt
)

from ecc_module import (
    generate_keys as ecc_generate,
    encrypt_text as ecc_encrypt,
    decrypt_text as ecc_decrypt,
    sign_data as ecc_sign,
    verify_signature as ecc_verify
)


Path("logs").mkdir(exist_ok=True)

logging.basicConfig(
    filename="logs/aes_activity.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)

logger = logging.getLogger("CRYPTO_LAB")


def aes_encrypt_operation(mode):
    source = input("Исходный файл: ").strip()
    destination = input("Зашифрованный файл: ").strip()
    password = getpass("Пароль AES: ")

    aes_encrypt(source, destination, password, mode)

    print(f"Успешно: AES-{mode}")
    logger.info("AES-%s encryption: %s", mode, Path(source).name)


def aes_decrypt_operation():
    source = input("Зашифрованный файл: ").strip()
    destination = input("Восстановленный файл: ").strip()
    password = getpass("Пароль AES: ")

    mode = aes_decrypt(source, destination, password)

    print(f"Расшифрование успешно: AES-{mode}")
    logger.info("AES-%s decryption: %s", mode, Path(source).name)


def rsa_keys_operation():
    password = getpass("Пароль закрытого ключа: ")
    size = input("Размер RSA (2048/3072/4096) [3072]: ").strip()
    size = int(size) if size else 3072

    rsa_generate(password, size)
    print(f"RSA-{size}: ключи созданы.")


def rsa_text_operation():
    print("1. Зашифровать текст")
    print("2. Расшифровать текст")
    choice = input("Выбор: ").strip()

    if choice == "1":
        message = input("Текст: ")
        destination = input("Файл для сохранения ciphertext: ").strip()

        encrypted = rsa_encrypt(message)
        Path(destination).write_bytes(encrypted)

        print("RSA-OAEP: шифрование успешно.")

    elif choice == "2":
        source = input("Файл ciphertext: ").strip()
        destination = input("Файл для открытого текста: ").strip()
        password = getpass("Пароль закрытого RSA-ключа: ")

        decrypted = rsa_decrypt(
            Path(source).read_bytes(),
            password
        )

        Path(destination).write_text(decrypted, encoding="utf-8")
        print("RSA-OAEP: расшифрование успешно.")

    else:
        print("Неверный выбор.")


def rsa_signature_operation():
    print("1. Создать подпись")
    print("2. Проверить подпись")
    choice = input("Выбор: ").strip()

    if choice == "1":
        source = input("Файл для подписания: ").strip()
        destination = input("Файл подписи: ").strip()
        password = getpass("Пароль закрытого RSA-ключа: ")

        signature = rsa_sign(Path(source).read_bytes(), password)
        Path(destination).write_bytes(signature)

        print("RSA-PSS: подпись создана.")

    elif choice == "2":
        source = input("Исходный файл: ").strip()
        signature_file = input("Файл подписи: ").strip()

        valid = rsa_verify(
            Path(source).read_bytes(),
            Path(signature_file).read_bytes()
        )

        print("Подпись действительна." if valid else "Подпись недействительна.")


def hybrid_operation():
    print("1. Зашифровать файл")
    print("2. Расшифровать файл")
    choice = input("Выбор: ").strip()

    if choice == "1":
        source = input("Исходный файл: ").strip()
        destination = input("Зашифрованный файл: ").strip()

        hybrid_encrypt(source, destination)
        print("Гибридное шифрование AES + RSA успешно.")

    elif choice == "2":
        source = input("Зашифрованный файл: ").strip()
        destination = input("Восстановленный файл: ").strip()
        password = getpass("Пароль закрытого RSA-ключа: ")

        hybrid_decrypt(source, destination, password)
        print("Гибридное расшифрование успешно.")


def ecc_encryption_operation():
    print("1. Зашифровать текст")
    print("2. Расшифровать текст")
    choice = input("Выбор: ").strip()

    if choice == "1":
        message = input("Текст: ")
        curve = input("Кривая (P-256/P-384/P-521) [P-256]: ").strip()
        curve = curve or "P-256"

        destination = input("Файл для ciphertext: ").strip()

        encrypted = ecc_encrypt(message, curve)
        Path(destination).write_bytes(encrypted)

        print(f"ECDH + AES-256-GCM: успешно, {curve}.")

    elif choice == "2":
        source = input("Файл ciphertext: ").strip()
        destination = input("Файл для открытого текста: ").strip()
        password = getpass("Пароль закрытого ECC-ключа: ")

        decrypted = ecc_decrypt(
            Path(source).read_bytes(),
            password
        )

        Path(destination).write_text(decrypted, encoding="utf-8")
        print("ECC: расшифрование успешно.")


def ecc_signature_operation():
    print("1. Создать подпись")
    print("2. Проверить подпись")
    choice = input("Выбор: ").strip()

    curve = input("Кривая (P-256/P-384/P-521) [P-256]: ").strip()
    curve = curve or "P-256"

    if choice == "1":
        source = input("Файл для подписания: ").strip()
        destination = input("Файл подписи: ").strip()
        password = getpass("Пароль закрытого ECC-ключа: ")

        signature = ecc_sign(
            Path(source).read_bytes(),
            password,
            curve
        )

        Path(destination).write_bytes(signature)
        print("ECDSA: подпись создана.")

    elif choice == "2":
        source = input("Исходный файл: ").strip()
        signature_file = input("Файл подписи: ").strip()

        valid = ecc_verify(
            Path(source).read_bytes(),
            Path(signature_file).read_bytes(),
            curve
        )

        print("Подпись действительна." if valid else "Подпись недействительна.")


def ecc_keys_operation():
    password = getpass("Пароль закрытого ECC-ключа: ")
    curve = input("Кривая (P-256/P-384/P-521) [P-256]: ").strip()
    curve = curve or "P-256"

    ecc_generate(password, curve)
    print(f"ECC: ключи {curve} созданы.")


def show_logs():
    path = Path("logs/aes_activity.log")

    print("\n--- ЖУРНАЛ СОБЫТИЙ ---")

    if not path.exists():
        print("Журнал пуст.")
        return

    lines = path.read_text(encoding="utf-8").splitlines()

    for line in lines[-20:]:
        print(line)


def run_benchmark():
    subprocess.run([sys.executable, "benchmark.py"], check=False)


def main():
    while True:
        print("\n" + "=" * 50)
        print("       CRYPTOGRAPHIC SECURITY APPLICATION")
        print("=" * 50)
        print("1.  AES-256-GCM: шифрование файла")
        print("2.  AES-256-CBC + HMAC: шифрование файла")
        print("3.  AES: расшифрование файла")
        print("4.  RSA: генерация ключей")
        print("5.  RSA-OAEP: шифрование / расшифрование текста")
        print("6.  RSA-PSS: цифровая подпись")
        print("7.  Гибридное шифрование AES + RSA")
        print("8.  ECC: генерация ключей")
        print("9.  ECC: ECDH + AES-256-GCM")
        print("10. ECDSA: цифровая подпись")
        print("11. Просмотр журнала событий")
        print("12. Бенчмарк производительности")
        print("0.  Выход")

        choice = input("\nВыберите действие: ").strip()

        try:
            if choice == "1":
                aes_encrypt_operation("GCM")
            elif choice == "2":
                aes_encrypt_operation("CBC")
            elif choice == "3":
                aes_decrypt_operation()
            elif choice == "4":
                rsa_keys_operation()
            elif choice == "5":
                rsa_text_operation()
            elif choice == "6":
                rsa_signature_operation()
            elif choice == "7":
                hybrid_operation()
            elif choice == "8":
                ecc_keys_operation()
            elif choice == "9":
                ecc_encryption_operation()
            elif choice == "10":
                ecc_signature_operation()
            elif choice == "11":
                show_logs()
            elif choice == "12":
                run_benchmark()
            elif choice == "0":
                print("Завершение работы.")
                break
            else:
                print("Неверный пункт меню.")

        except Exception as error:
            print(f"Операция не выполнена: {type(error).__name__}")
            logger.exception("Operation failed: %s", type(error).__name__)


if __name__ == "__main__":
    main()
