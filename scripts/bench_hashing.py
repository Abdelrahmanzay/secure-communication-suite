"""Measure SHA-256 and MD5 speed and the SHA-256 avalanche effect.

Run from the project folder:  python scripts/bench_hashing.py
"""
import hashlib
import os
import platform
import secrets
import sys
import time
from pathlib import Path

# Let the script import scs when started as "python scripts/bench_hashing.py".
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scs.crypto import hashing  # noqa: E402

MB = 1024 * 1024
SIZES_MB = [1, 50]
REPEATS = 5          # keep the best of several runs to reduce noise from other programs
AVALANCHE_TRIALS = 1000
AVALANCHE_INPUT = 64  # bytes, one SHA-256 block of input


def cpu_name() -> str:
    """Readable CPU name; platform.processor() is vague on Windows."""
    if sys.platform == "win32":
        import winreg

        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            )
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def md5(data: bytes) -> bytes:
    # usedforsecurity=False: MD5 is only measured here, never used to protect data.
    return hashlib.md5(data, usedforsecurity=False).digest()


def speed(function, data: bytes) -> float:
    """Return the best throughput in MB/s over REPEATS runs."""
    best = float("inf")
    for _ in range(REPEATS):
        start = time.perf_counter()
        function(data)
        best = min(best, time.perf_counter() - start)
    return len(data) / MB / best


def changed_bits(a: bytes, b: bytes) -> int:
    """Number of bit positions where a and b differ."""
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def avalanche() -> tuple[float, float, float]:
    """Flip one random bit of a random input; return mean, min and max share of output bits changed."""
    shares = []
    for _ in range(AVALANCHE_TRIALS):
        original = bytearray(os.urandom(AVALANCHE_INPUT))
        flipped = bytearray(original)
        bit = secrets.randbelow(AVALANCHE_INPUT * 8)
        flipped[bit // 8] ^= 1 << (bit % 8)
        diff = changed_bits(hashing.sha256(bytes(original)), hashing.sha256(bytes(flipped)))
        shares.append(diff / 256)
    return sum(shares) / len(shares), min(shares), max(shares)


def main() -> None:
    print(f"CPU:    {cpu_name()}")
    print(f"Python: {platform.python_version()} ({platform.system()} {platform.release()})")
    print(f"OpenSSL: {__import__('ssl').OPENSSL_VERSION}")
    print()
    print(f"Speed, best of {REPEATS} runs")
    print(f"{'size':>6}  {'SHA-256 MB/s':>12}  {'MD5 MB/s':>10}")
    for size in SIZES_MB:
        data = os.urandom(size * MB)
        print(f"{size:>4} MB  {speed(hashing.sha256, data):>12.0f}  {speed(md5, data):>10.0f}")
    print()
    mean, low, high = avalanche()
    print(f"Avalanche, {AVALANCHE_TRIALS} single-bit flips of a {AVALANCHE_INPUT}-byte input")
    print(f"SHA-256 output bits changed: mean {mean:.2%}, min {low:.2%}, max {high:.2%} (ideal 50%)")


if __name__ == "__main__":
    main()
