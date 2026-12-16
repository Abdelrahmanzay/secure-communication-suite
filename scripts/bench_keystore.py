"""Measure the cost of the key store's scrypt step and of opening stores.

Run from the project folder:  python scripts/bench_keystore.py
The numbers go into the Results section of docs/report/04-key-management.md.
"""
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scs.keys.keystore import SCRYPT_N, SCRYPT_P, SCRYPT_R, KeyStore, derive_kek  # noqa: E402

REPEATS = 5
PASSPHRASE = "benchmark passphrase"  # throwaway, only for this measurement


def cpu_name() -> str:
    """platform.processor() is vague on Windows, so ask the OS for the full name."""
    try:
        if sys.platform == "win32":
            import winreg

            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        if sys.platform == "darwin":
            return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return platform.processor() or "unknown"


def median_time(action) -> float:
    """Run action REPEATS times and return the median in milliseconds.

    The median ignores one slow run caused by something else on the computer.
    """
    times = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        action()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


def bench_scrypt():
    print(f"\nscrypt, r={SCRYPT_R}, p={SCRYPT_P}, median of {REPEATS} runs")
    print(f"{'N':>8} {'memory':>8} {'time':>10}")
    salt = secrets.token_bytes(16)
    for exponent in (14, 15, 16, 17):
        n = 2**exponent
        ms = median_time(lambda: derive_kek(PASSPHRASE, salt, n, SCRYPT_R, SCRYPT_P))
        memory_mib = 128 * SCRYPT_R * n // 2**20
        print(f"{'2^' + str(exponent):>8} {str(memory_mib) + ' MiB':>8} {ms:>7.1f} ms")


def bench_open():
    with tempfile.TemporaryDirectory() as folder:
        # Build every store first, so nothing is printed if the block cipher is missing
        paths = {}
        for count in (1, 10, 100):
            paths[count] = Path(folder) / f"{count}.keystore"
            store = KeyStore.create(paths[count], PASSPHRASE)
            for i in range(count):
                store.generate_aes(f"key{i}")

        print(f"\nOpening a store (N=2^{SCRYPT_N.bit_length() - 1}), median of {REPEATS} runs")
        print(f"{'keys':>6} {'file size':>10} {'open':>10} {'open + read all':>16}")
        for count, path in paths.items():

            def open_and_read():
                opened = KeyStore.open(path, PASSPHRASE)
                for name in opened.names():
                    opened.get(name)

            open_ms = median_time(lambda: KeyStore.open(path, PASSPHRASE))
            read_ms = median_time(open_and_read)
            size_kib = os.path.getsize(path) / 1024
            print(f"{count:>6} {size_kib:>7.1f} KiB {open_ms:>7.1f} ms {read_ms:>13.1f} ms")


def main():
    print(f"CPU:    {cpu_name()}")
    print(f"Python: {platform.python_version()} ({platform.python_implementation()}, {platform.system()} {platform.release()})")
    print(f"OpenSSL: {__import__('ssl').OPENSSL_VERSION}")
    bench_scrypt()
    try:
        bench_open()
    except NotImplementedError:
        print("\nOpening a store needs the block cipher module, which is not finished yet.")


if __name__ == "__main__":
    main()
