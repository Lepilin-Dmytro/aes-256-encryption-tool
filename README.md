# AES-256 File Encryption Tool

A Python application for secure file encryption and decryption using AES-256.

## Features

- AES-256 encryption and decryption.
- Support for AES-GCM and AES-CBC modes.
- Password-based key derivation using PBKDF2-HMAC-SHA256.
- Random salt and initialization vectors.
- Data integrity verification using authentication tags and HMAC-SHA256.
- Event logging for encryption and decryption operations.
- Performance benchmarking for different file sizes.

## Technologies

- Python 3
- Cryptography library
- AES-256
- PBKDF2-HMAC-SHA256
- HMAC-SHA256

## Installation

Install dependencies:

    pip install -r requirements.txt

## Usage

Run the application:

    python main.py

Run performance tests:

    python benchmark.py

## Project Structure

    lr4-aes/
    ├── main.py
    ├── aes_module.py
    ├── benchmark.py
    ├── data/
    ├── outputs/
    ├── logs/
    ├── requirements.txt
    └── README.md
