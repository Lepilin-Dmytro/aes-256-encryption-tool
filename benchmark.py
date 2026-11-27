import os
import time
import csv
import tracemalloc
from pathlib import Path
from aes_module import encrypt_file, decrypt_file

PASSWORD = "Benchmark_Test_2026!"

SIZES = {
    "1 KB": 1024,
    "1 MB": 1024 * 1024,
    "10 MB": 10 * 1024 * 1024
}

MODES = ["GCM", "CBC"]

Path("outputs").mkdir(exist_ok=True)
Path("data").mkdir(exist_ok=True)

results = []

print("\nAES-256 PERFORMANCE TEST")
print("=" * 65)

for size_name, size in SIZES.items():

    source = Path("data/benchmark_input.bin")
    source.write_bytes(os.urandom(size))

    for mode in MODES:

        encrypted = Path(f"outputs/benchmark_{mode}.aes")
        restored = Path("outputs/benchmark_restored.bin")

        enc_times = []
        dec_times = []
        memory_values = []

        for _ in range(3):

            tracemalloc.start()
            start = time.perf_counter()

            encrypt_file(
                str(source),
                str(encrypted),
                PASSWORD,
                mode=mode
            )

            enc_times.append(time.perf_counter() - start)

            _, peak = tracemalloc.get_traced_memory()
            memory_values.append(peak / 1024 / 1024)
            tracemalloc.stop()

            start = time.perf_counter()

            decrypt_file(
                str(encrypted),
                str(restored),
                PASSWORD
            )

            dec_times.append(time.perf_counter() - start)

            assert source.read_bytes() == restored.read_bytes()

        enc_avg = sum(enc_times) / len(enc_times)
        dec_avg = sum(dec_times) / len(dec_times)
        mem_avg = sum(memory_values) / len(memory_values)

        results.append([
            size_name,
            mode,
            round(enc_avg, 6),
            round(dec_avg, 6),
            round(mem_avg, 3)
        ])

        print(
            f"{size_name:6} | AES-{mode:3} | "
            f"Encrypt: {enc_avg:.6f} s | "
            f"Decrypt: {dec_avg:.6f} s | "
            f"Memory: {mem_avg:.3f} MB"
        )

with open("outputs/benchmark_results.csv", "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "File size",
        "AES mode",
        "Encryption time (s)",
        "Decryption time (s)",
        "Peak memory (MB)"
    ])
    writer.writerows(results)

print("\nAll tests completed successfully!")
print("Results saved to outputs/benchmark_results.csv")
