"""Measure encryption speed of AES-256-GCM, AES-128-GCM and DES-CBC.

Run from the repository root:  python scripts/bench_block_cipher.py
Each case runs five times on random data and the median speed is printed.
1 MB = 1,048,576 bytes. Only encryption is timed; key and data setup are not.
"""
import os
import platform
import statistics
import sys
import time

from Crypto.Cipher import AES, DES

SIZES_MB = [1, 50]
RUNS = 5
MB = 1024 * 1024


def aes_gcm(key_size):
    def run(data):
        key = os.urandom(key_size)
        cipher = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))
        cipher.encrypt_and_digest(data)
    return run


def des_cbc(data):
    # The test sizes are multiples of 8 bytes, so no padding is needed.
    cipher = DES.new(os.urandom(8), DES.MODE_CBC, iv=os.urandom(8))
    cipher.encrypt(data)


CASES = [
    ("AES-256-GCM", aes_gcm(32)),
    ("AES-128-GCM", aes_gcm(16)),
    ("DES-CBC", des_cbc),
]


def median_speed(function, data):
    """Median speed in MB/s over RUNS runs."""
    speeds = []
    for _ in range(RUNS):
        start = time.perf_counter()
        function(data)
        seconds = time.perf_counter() - start
        speeds.append(len(data) / MB / seconds)
    return statistics.median(speeds)


def main():
    print(f"Python {platform.python_version()} on {platform.system()} {platform.release()}")
    print(f"Processor: {platform.processor() or 'unknown'}")
    print(f"Median of {RUNS} runs, MB/s (higher is faster)")
    print()
    header = f"{'Algorithm':<14}" + "".join(f"{f'{size} MB':>12}" for size in SIZES_MB)
    print(header)
    print("-" * len(header))
    data = {size: os.urandom(size * MB) for size in SIZES_MB}
    for name, function in CASES:
        row = f"{name:<14}"
        for size in SIZES_MB:
            row += f"{median_speed(function, data[size]):>12.1f}"
        print(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
