"""OpenSSH and age own cryptography; tar owns packaging. Keys never enter captured argv."""

from pathlib import Path
import shutil
import subprocess
import sys

from . import archive
from .admission import BUCKETS, canonical, require, sha256


def encrypt(capture, state, staging, recipient):
    tar = state / "seed.tar"
    names = ["manifest.json", *sorted(str(p.relative_to(staging)).replace("\\", "/")
                                     for p in (staging / "registry").iterdir())]
    listing = state / "tar-members"
    listing.write_text("\n".join(names) + "\n")
    capture.run(["tar", "--format=ustar", "-cf", str(tar), "-C", str(staging),
                 "-T", str(listing)],
                state, timeout=120)
    require(tar.stat().st_size <= archive.MAX_TAR)
    recipient_file = state / "recipient"
    recipient_file.write_text(recipient)
    recipient_file.chmod(0o600)
    age = capture.seed_age
    output = state / "seed.tar.age"
    # Adjust ordinary authenticated zero padding by observed CLI output length, without
    # parsing or reproducing age framing. No bytes may be appended to ciphertext.
    original = tar.stat().st_size
    for bucket in BUCKETS:
        length = max(original, bucket - 65536)
        for _ in range(4):
            with tar.open("r+b") as stream:
                stream.truncate(length)
            output.unlink(missing_ok=True)
            capture.run([str(age), "-R", str(recipient_file), "-o", str(output), str(tar)],
                        state, timeout=120)
            delta = bucket - output.stat().st_size
            if delta == 0:
                return output
            length += delta
            if length < original or length > archive.MAX_TAR:
                break
    raise ValueError("seed-padding-unqualified")


def sign(capture, ciphertext, key):
    capture.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "seed-v1",
                 str(ciphertext)], ciphertext.parent, timeout=60)
    return Path(str(ciphertext) + ".sig")


def authenticate(capture, opaque, entry, signers):
    require(opaque.is_dir() and not opaque.is_symlink()
            and {p.name for p in opaque.iterdir()} == {"seed.tar.age", "seed.sig"})
    ciphertext, signature = opaque / "seed.tar.age", opaque / "seed.sig"
    for path, limit in ((ciphertext, entry["ciphertext_bytes"]), (signature, 16_384)):
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit)
    require(ciphertext.stat().st_size == entry["ciphertext_bytes"]
            and sha256(ciphertext) == entry["ciphertext_sha256"])
    allowed = opaque.parent / "allowed-signers"
    allowed.write_text(signers)
    allowed.chmod(0o600)
    # OpenSSH verify consumes ciphertext on stdin; its output inherits private Capture pipes.
    capture.run([sys.executable, str(Path(__file__).with_name("verify_child.py")), str(allowed),
                 str(signature), str(ciphertext)], opaque.parent, timeout=60)
    return ciphertext


def decrypt(capture, state, ciphertext, key, identity):
    tar = state / "decrypted.tar"
    # The age child streams into a bounded file and returns only after full authentication.
    capture.run([sys.executable, str(Path(__file__).with_name("decrypt_child.py")),
                 str(capture.seed_age), str(key), str(ciphertext), str(tar)], state, timeout=120)
    return archive.extract(capture, tar, state / "extracted", identity)


def publish(ciphertext, signature, target):
    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()))
    shutil.copyfile(ciphertext, target / "seed.tar.age")
    shutil.copyfile(signature, target / "seed.sig")
