"""Bound age CLI plaintext output, and never expose an unauthenticated partial restore."""

from pathlib import Path
import subprocess
import sys

LIMIT = 1_000_000_000


def copy_bounded(source, target):
    total = 0
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        total += len(chunk)
        if total > LIMIT:
            raise ValueError("seed-plaintext-bound")
        target.write(chunk)


def decrypt(arguments):
    age, key, ciphertext, destination = arguments
    path = Path(destination)
    process = subprocess.Popen([age, "--decrypt", "-i", key, ciphertext], stdout=subprocess.PIPE)
    completed = False
    try:
        with path.open("xb") as target:
            copy_bounded(process.stdout, target)
        if process.wait() != 0:
            raise ValueError("seed-age-authentication")
        completed = True
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        if not completed:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    decrypt(sys.argv[1:])
