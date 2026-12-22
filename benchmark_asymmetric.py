import csv
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REPEATS = 3
MESSAGE = b"Laboratory Work 4 asymmetric cryptography benchmark"
RESULTS = []

Path("outputs").mkdir(exist_ok=True)


def measure(operation):
    times = []

    for _ in range(REPEATS):
        start = time.perf_counter()
        operation()
        times.append(time.perf_counter() - start)

    return sum(times) / len(times)


def add_result(algorithm, operation, elapsed):
    RESULTS.append([
        algorithm,
        operation,
        round(elapsed, 6)
    ])
    print(f"{algorithm:15} | {operation:25} | {elapsed:.6f} s")


print("\nASYMMETRIC CRYPTOGRAPHY BENCHMARK")
print("=" * 75)

# RSA comparison
for size in (2048, 3072, 4096):
    print(f"\n--- RSA-{size} ---")

    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=size
    )
    public_key = key.public_key()

    add_result(
        f"RSA-{size}",
        "Key generation",
        measure(lambda: rsa.generate_private_key(
            public_exponent=65537,
            key_size=size
        ))
    )

    encrypted = public_key.encrypt(
        MESSAGE,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    add_result(
        f"RSA-{size}",
        "OAEP encryption",
        measure(lambda: public_key.encrypt(
            MESSAGE,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        ))
    )

    add_result(
        f"RSA-{size}",
        "OAEP decryption",
        measure(lambda: key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        ))
    )

    signature = key.sign(
        MESSAGE,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    add_result(
        f"RSA-{size}",
        "PSS signing",
        measure(lambda: key.sign(
            MESSAGE,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        ))
    )

    add_result(
        f"RSA-{size}",
        "PSS verification",
        measure(lambda: public_key.verify(
            signature,
            MESSAGE,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        ))
    )


# ECC comparison
curves = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1
}

for name, curve_class in curves.items():
    print(f"\n--- ECC {name} ---")

    private_key = ec.generate_private_key(curve_class())
    public_key = private_key.public_key()

    add_result(
        name,
        "Key generation",
        measure(lambda: ec.generate_private_key(curve_class()))
    )

    peer_private = ec.generate_private_key(curve_class())
    peer_public = peer_private.public_key()

    add_result(
        name,
        "ECDH key agreement",
        measure(lambda: private_key.exchange(
            ec.ECDH(), peer_public
        ))
    )

    shared_secret = private_key.exchange(ec.ECDH(), peer_public)

    add_result(
        name,
        "HKDF key derivation",
        measure(lambda: HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"benchmark-salt",
            info=b"LR4-BENCHMARK"
        ).derive(shared_secret))
    )

    signature = private_key.sign(
        MESSAGE,
        ec.ECDSA(hashes.SHA256())
    )

    add_result(
        name,
        "ECDSA signing",
        measure(lambda: private_key.sign(
            MESSAGE,
            ec.ECDSA(hashes.SHA256())
        ))
    )

    add_result(
        name,
        "ECDSA verification",
        measure(lambda: public_key.verify(
            signature,
            MESSAGE,
            ec.ECDSA(hashes.SHA256())
        ))
    )


with open(
    "outputs/asymmetric_benchmark_results.csv",
    "w",
    newline="",
    encoding="utf-8"
) as file:
    writer = csv.writer(file)
    writer.writerow([
        "Algorithm",
        "Operation",
        "Average time (seconds)"
    ])
    writer.writerows(RESULTS)

print("\n" + "=" * 75)
print("ASYMMETRIC BENCHMARK COMPLETED")
print("Results: outputs/asymmetric_benchmark_results.csv")
