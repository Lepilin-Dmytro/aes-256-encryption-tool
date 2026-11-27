import logging
import getpass
from pathlib import Path

from aes_module import encrypt_file, decrypt_file


# Настройка журнала событий
Path("logs").mkdir(exist_ok=True)

logging.basicConfig(
    filename="logs/aes_activity.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)

logger = logging.getLogger("AES_LAB")


def encrypt_operation():
    print("\n--- Шифрование файла ---")

    source = input("Путь к исходному файлу: ").strip()
    destination = input("Путь для зашифрованного файла: ").strip()

    mode = input("Режим AES (GCM/CBC): ").strip().upper()

    if mode not in ("GCM", "CBC"):
        print("Ошибка: выберите GCM или CBC.")
        return

    password = getpass.getpass("Введите пароль: ")

    try:
        encrypt_file(source, destination, password, mode)

        print(f"\nФайл успешно зашифрован: {destination}")
        print(f"Использованный режим: AES-{mode}")

        logger.info(
            "Успешное шифрование | режим=%s | файл=%s",
            mode,
            Path(source).name
        )

    except Exception as error:
        print(f"\nОшибка шифрования: {error}")

        logger.error(
            "Ошибка шифрования | файл=%s | тип=%s",
            Path(source).name,
            type(error).__name__
        )


def decrypt_operation():
    print("\n--- Расшифрование файла ---")

    source = input("Путь к зашифрованному файлу: ").strip()
    destination = input("Путь для восстановленного файла: ").strip()

    password = getpass.getpass("Введите пароль: ")

    try:
        mode = decrypt_file(source, destination, password)

        print(f"\nФайл успешно расшифрован: {destination}")
        print(f"Определённый режим: AES-{mode}")
        print("Проверка целостности пройдена.")

        logger.info(
            "Успешное расшифрование | режим=%s | файл=%s",
            mode,
            Path(source).name
        )

    except Exception as error:
        print(f"\nОшибка расшифрования или проверки целостности: {error}")

        logger.warning(
            "Неудачное расшифрование | файл=%s | тип=%s",
            Path(source).name,
            type(error).__name__
        )


def show_logs():
    print("\n--- Последние события журнала ---")

    log_file = Path("logs/aes_activity.log")

    if not log_file.exists():
        print("Журнал пока пуст.")
        return

    lines = log_file.read_text(encoding="utf-8").splitlines()

    if not lines:
        print("Журнал пока пуст.")
        return

    for line in lines[-15:]:
        print(line)


def main():
    print("=" * 45)
    print(" AES-256 ENCRYPTION APPLICATION")
    print("=" * 45)

    while True:
        print("\nВыберите действие:")
        print("1. Зашифровать файл")
        print("2. Расшифровать файл")
        print("3. Просмотреть журнал событий")
        print("4. Выход")

        choice = input("\nВаш выбор: ").strip()

        if choice == "1":
            encrypt_operation()

        elif choice == "2":
            decrypt_operation()

        elif choice == "3":
            show_logs()

        elif choice == "4":
            print("Завершение работы.")
            break

        else:
            print("Неверный выбор. Попробуйте ещё раз.")


if __name__ == "__main__":
    main()
