"""Run with python scripts/bench_auth.py from the project root."""
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import mean, stdev
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scs.auth import certificates
from scs.auth.passwords import LOCK_SECONDS, UserDatabase
from scs.crypto import public_key

RUNS = 50
PASSWORD = "benchmark password"
WRONG = "wrong password"


class Clock:
    """Jumps past the lock before every call, so 50 wrong passwords never lock the account."""

    now = 0.0

    def __call__(self):
        return self.now


def milliseconds(function, *args):
    start = perf_counter()
    function(*args)
    return (perf_counter() - start) * 1000


def cpu_name():
    if sys.platform == "darwin":  # platform.processor() only says "i386" or "arm" here
        command = ["sysctl", "-n", "machdep.cpu.brand_string"]
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    return platform.processor() or platform.machine()


def show(label, samples):
    print(f"{label:<40} {mean(samples):9.3f} {stdev(samples):9.3f}")


def main():
    print("CPU:", cpu_name())
    print("System:", platform.platform())
    print("Python:", platform.python_version())

    with tempfile.TemporaryDirectory() as folder:
        clock = Clock()
        users = UserDatabase(Path(folder) / "users.json", clock=clock)
        users.register("alice", PASSWORD)
        print(f"\nOne correct login: {milliseconds(users.verify, 'alice', PASSWORD):.3f} ms")

        existing, unknown = [], []
        for _ in range(RUNS):  # alternate, so a busy moment affects both equally
            clock.now += LOCK_SECONDS + 1
            existing.append(milliseconds(users.verify, "alice", WRONG))
            unknown.append(milliseconds(users.verify, "nobody", WRONG))

    ca_private, _ = public_key.generate_keypair()
    _, public = public_key.generate_keypair()
    ca_cert = certificates.create_ca("Benchmark CA", ca_private)
    issue_args = (ca_private, ca_cert, "alice", public)
    cert = certificates.issue_certificate(*issue_args)
    issue = [milliseconds(certificates.issue_certificate, *issue_args) for _ in range(RUNS)]
    check_args = (cert, ca_cert, "alice", "user")
    check = [milliseconds(certificates.verify_certificate, *check_args) for _ in range(RUNS)]

    print(f"\n{f'Milliseconds over {RUNS} runs':<40} {'average':>9} {'std dev':>9}")
    show("verify, existing user, wrong password", existing)
    show("verify, unknown user", unknown)
    show("issue a certificate (RSA-3072)", issue)
    show("verify a certificate (RSA-3072)", check)


if __name__ == "__main__":
    main()
