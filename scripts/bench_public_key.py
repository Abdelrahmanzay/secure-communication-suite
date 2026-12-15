"""Run with python scripts/bench_public_key.py from the project root."""
import platform
import sys
from pathlib import Path
from statistics import median
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scs.crypto import public_key as pk


def measure(operation, *args, runs=10):
    samples = []
    for _ in range(runs):
        start = perf_counter_ns()
        result = operation(*args)
        samples.append(perf_counter_ns() - start)
    return median(samples) / 1_000_000, result


def main():
    print("Python", platform.python_version())
    print("Median milliseconds (5 key generations, 10 other calls)")
    print(f"{'Algorithm':<11} {'Keygen':>11} {'Encrypt':>10} {'Decrypt':>10}"
          f" {'Sign':>10} {'Verify':>10} {'Agree':>10}")
    data = bytes(32)
    for bits in (2048, 3072, 4096):
        gen, (private, public) = measure(pk.generate_keypair, bits, runs=5)
        enc, ciphertext = measure(pk.encrypt, public, data)
        dec, recovered = measure(pk.decrypt, private, ciphertext)
        sign, signature = measure(pk.sign, private, data)
        verify, valid = measure(pk.verify, public, data, signature)
        assert recovered == data and valid
        print(f"RSA-{bits}    {gen:11.4f} {enc:10.4f} {dec:10.4f}"
              f" {sign:10.4f} {verify:10.4f} {'-':>10}", flush=True)

    gen, (private, public) = measure(pk.ecdh_keypair, runs=5)
    peer_private, peer_public = pk.ecdh_keypair()
    agree, secret = measure(pk.ecdh_shared, private, peer_public)
    assert secret == pk.ecdh_shared(peer_private, public)
    print(f"X25519      {gen:11.4f}" + f" {'-':>10}" * 4 + f" {agree:10.4f}")


if __name__ == "__main__":
    main()
