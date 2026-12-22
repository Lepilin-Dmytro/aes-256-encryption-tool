import os
import csv
import time
import tracemalloc
from pathlib import Path
from getpass import getpass

from aes_module import encrypt_file as aes_encrypt
from aes_module import decrypt_file as aes_decrypt

from rsa_module import (
    encrypt_text,
    decrypt_text,
    sign_data,
    verify_signature
)

from hybrid_module import (
    encrypt_file as hybrid_encrypt,
    decrypt_file as hybrid_decrypt
)


SIZES = {
    "1 KB": 1024,
    "1 MB": 1024 * 1024,
    "10 MB": 10 * 1024 * 1024
}

REPEATS = 3

Path("outputs").mkdir(exist_ok=True)
Path("data").mkdir(exist_ok=True)

results = []


def measure(operation):
    times = []
    memory_values = []

    for _ in range(REPEATS):
        tracemalloc.start()
        start = time.perf_counter()

        operation()

        elapsed = time.perf_counter() - start
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        times.append(elapsed)
        memory_values.append(peak / 1024 / 1024)

    return (
        sum(times) / len(times),
        sum(memory_values) / len(memory_values)
    )


def add_result(algorithm, operation, size, elapsed, memory):
    results.append([
        algorithm,
        operation,
        size,
        round(elapsed, 6),
        round(memory, 3)
    ])

    print(
        f"{algorithm:18} | {operation:12} | "
        f"{size:6} | {elapsed:.6f} s | {memory:.3f} MB"
    )


print("\nCRYPTOGRAPHIC PERFORMANCE BENCHMARK")
print("=" * 85)

aes_password = getpass("Пароль для AES-тестов: ")
rsa_password = getpass("Пароль закрытого RSA-ключа: ")

rsa_message = "RSA benchmark laboratory test"
rsa_data = rsa_message.encode("utf-8")

print("\n--- RSA-OAEP ---")

encrypted_message = encrypt_text(rsa_message)

elapsed, memory = measure(
    lambda: encrypt_text(rsa_message)
)
add_result("RSA-3072-OAEP", "Encryption", "Small", elapsed, memory)

elapsed, memory = measure(
    lambda: decrypt_text(encrypted_message, rsa_password)
)
add_result("RSA-3072-OAEP", "Decryption", "Small", elapsed, memory)

print("\n--- RSA-PSS ---")

signature = sign_data(rsa_data, rsa_password)

elapsed, memory = measure(
    lambda: sign_data(rsa_data, rsa_password)
)
add_result("RSA-3072-PSS", "Signing", "Small", elapsed, memory)

elapsed, memory = measure(
    lambda: verify_signature(rsa_data, signature)
)
add_result("RSA-3072-PSS", "Verification", "Small", elapsed, memory)

print("\n--- AES AND HYBRID ---")

for size_name, size in SIZES.items():
    source = Path("data/benchmark_input.bin")
    source.write_bytes(os.urandom(size))

    for mode in ("GCM", "CBC"):
        encrypted = Path(f"outputs/bench_{mode}.aes")
        restored = Path("outputs/bench_restored.bin")

        def encrypt():
            aes_encrypt(
                str(source),
                str(encrypted),
                aes_password,
                mode=mode
            )

        def decrypt():
            aes_decrypt(
                str(encrypted),
                str(restored),
                aes_password
            )

        enc_time, enc_memory = measure(encrypt)
        dec_time, dec_memory = measure(decrypt)

        if source.read_bytes() != restored.read_bytes():
            raise RuntimeError(f"AES-{mode}: integrity check failed")

        add_result(
            f"AES-256-{mode}", "Encryption",
            size_name, enc_time, enc_memory
        )
        add_result(
            f"AES-256-{mode}", "Decryption",
            size_name, dec_time, dec_memory
        )

    encrypted = Path("outputs/bench_hybrid.hyb")
    restored = Path("outputs/bench_hybrid_restored.bin")

    def hybrid_enc():
        hybrid_encrypt(str(source), str(encrypted))

    def hybrid_dec():
        hybrid_decrypt(
            str(encrypted),
            str(restored),
            rsa_password
        )

    enc_time, enc_memory = measure(hybrid_enc)
    dec_time, dec_memory = measure(hybrid_dec)

    if source.read_bytes() != restored.read_bytes():
        raise RuntimeError("Hybrid: integrity check failed")

    add_result(
        "Hybrid AES+RSA", "Encryption",
        size_name, enc_time, enc_memory
    )
    add_result(
        "Hybrid AES+RSA", "Decryption",
        size_name, dec_time, dec_memory
    )


with open(
    "outputs/benchmark_results.csv",
    "w",
    newline="",
    encoding="utf-8"
) as file:
    writer = csv.writer(file)
    writer.writerow([
        "Algorithm",
        "Operation",
        "Data size",
        "Average time (s)",
        "Average peak Python memory (MB)"
    ])
    writer.writerows(results)

print("\n" + "=" * 85)
print("ALL BENCHMARK TESTS COMPLETED SUCCESSFULLY")
print("Results: outputs/benchmark_results.csv")
