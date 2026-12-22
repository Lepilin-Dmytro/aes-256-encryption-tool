# Cryptographic Security Application

A Python cryptographic application developed for Laboratory Work 4: Implementation of Symmetric and Asymmetric Encryption.

The project demonstrates symmetric encryption, asymmetric cryptography, hybrid encryption, digital signatures, integrity verification, error handling and performance benchmarking.

## Features

### 1. Symmetric Encryption — AES-256
- AES-256-GCM authenticated encryption.
- AES-256-CBC with HMAC-SHA256 integrity protection.
- PBKDF2-HMAC-SHA256 password-based key derivation.
- 600,000 PBKDF2 iterations.
- Cryptographically secure random salt, nonce and IV generation.
- Authentication and integrity verification before accepting decrypted data.

### 2. Asymmetric Cryptography — RSA
- RSA key generation: 2048, 3072 and 4096 bits.
- Password-protected PKCS8 private keys.
- PEM public key export.
- RSA-OAEP with SHA-256 encryption and decryption.
- RSA-PSS with SHA-256 digital signatures and verification.

### 3. Elliptic Curve Cryptography — ECC
- P-256, P-384 and P-521 elliptic curves.
- ECDH shared-secret derivation.
- HKDF-SHA256 key derivation.
- AES-256-GCM encryption using derived keys.
- ECDSA digital signatures and verification.

### 4. Hybrid Encryption
- Random AES-256 session key generation.
- RSA-OAEP protection of the session key.
- AES-256-GCM file encryption.
- RSA private-key recovery of the session key.
- Support for RSA-2048, RSA-3072 and RSA-4096 key sizes.

### 5. Benchmarking and Logging
- AES-GCM and AES-CBC performance measurements.
- RSA-OAEP encryption and decryption measurements.
- RSA-PSS signing and verification measurements.
- Hybrid encryption benchmarks.
- Processing of 1 KB, 1 MB and 10 MB test files.
- CSV benchmark result export.
- Application event logging.

## Requirements

- Python 3.10 or newer.
- cryptography Python package.

## Installation

Clone the repository:

    git clone https://github.com/Lepilin-Dmytro/aes-256-encryption-tool.git

Enter the project directory:

    cd aes-256-encryption-tool

Create a virtual environment:

    python -m venv .venv

Activate it on Linux:

    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

## Run the Application

    python main.py

The console menu provides access to AES, RSA, hybrid encryption, ECC, digital signatures, logging and benchmarking.

## Run Benchmarks

    python benchmark.py

Results are saved to:

    outputs/benchmark_results.csv

Benchmark measurements include execution time and peak Python-tracked memory allocations. Results depend on hardware, operating system and system load.

## Security and Key Management

- Private keys must never be committed to the repository.
- RSA and ECC private keys are stored locally in the `keys/` directory.
- Private key files are encrypted with a password.
- AES-GCM provides authenticated encryption.
- AES-CBC uses HMAC-SHA256 for integrity verification.
- RSA-OAEP is intended for small messages and session keys, not large files.
- Hybrid encryption uses AES-GCM for data and RSA-OAEP for session-key protection.
- Cryptographically secure random number generation is used for cryptographic parameters.

### Key Rotation Recommendations

1. Generate a new key pair using the application.
2. Distribute the new public key to authorized communication partners.
3. Use the new key pair for subsequent encryption and signature operations.
4. Retain old private keys securely while data encrypted with the corresponding public keys still needs to be recovered.
5. Back up private keys securely and restrict access to them.
6. Destroy obsolete private keys securely when they are no longer required.

Key rotation is described as an operational security procedure and is not automated by the application.

## Error Handling and Integrity Tests

The application includes cryptographic validation mechanisms:

- Incorrect passwords prevent private-key loading or successful decryption.
- Modified AES-GCM ciphertext is rejected by authentication verification.
- Modified AES-CBC ciphertext is rejected by HMAC verification.
- Invalid digital signatures are reported as invalid.
- Malformed or incomplete hybrid files are rejected.

## Project Structure

    lr4-aes/
    ├── main.py
    ├── aes_module.py
    ├── rsa_module.py
    ├── ecc_module.py
    ├── hybrid_module.py
    ├── benchmark.py
    ├── data/
    │   └── test.txt
    ├── outputs/
    │   └── benchmark_results.csv
    ├── logs/
    ├── requirements.txt
    ├── .gitignore
    └── README.md

## Author

Laboratory Work 4 — Symmetric and Asymmetric Cryptography.

## Asymmetric Cryptography Benchmark

Run the extended RSA and ECC comparison:

    python benchmark_asymmetric.py

The benchmark compares:
- RSA-2048, RSA-3072 and RSA-4096.
- ECC P-256, P-384 and P-521.
- RSA key generation, OAEP encryption/decryption and PSS signatures.
- ECC key generation, ECDH key agreement, HKDF derivation and ECDSA signatures.

Results are saved to:

    outputs/asymmetric_benchmark_results.csv

Each operation is measured three times. Reported values are average execution times in seconds.
