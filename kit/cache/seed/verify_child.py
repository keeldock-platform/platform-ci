"""Feed authenticated ciphertext to the maintained OpenSSH verifier through private stdin."""

from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    allowed, signature, ciphertext = sys.argv[1:]
    with Path(ciphertext).open("rb") as payload:
        raise SystemExit(subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed,
            "-I", "seed-producer", "-n", "seed-v1", "-s", signature],
            stdin=payload, check=False).returncode)
