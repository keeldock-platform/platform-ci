"""Native opt-in toolchains and distribution development libraries, captured by caller."""

import os
import json
from pathlib import Path
import shutil
import urllib.request

import linux_qualification
from apt_downloads import client as apt_downloads
from machines.catalog import CONTAINERS

# Container jobs run unprivileged (like hosted runners); only provisioning uses sudo.
PRIVILEGED = ['sudo', '-n']
PACKAGES = {
    "fedora": ["dnf", "install", "-y", "gcc", "gcc-c++", "make", "perl-core", "pkgconf-pkg-config",
               "openssl-devel", "gtk3-devel", "webkit2gtk4.1-devel", "libsoup3-devel",
               "libappindicator-gtk3-devel", "librsvg2-devel", "libxdo-devel", "file"],
    "arch": ["pacman", "-Syu", "--noconfirm", "--needed", "base-devel", "openssl",
             "gtk3", "webkit2gtk-4.1", "libsoup3", "libappindicator-gtk3", "librsvg",
             "xdotool", "file"],
    "debian": ["apt-get", "install", "-y", "--no-install-recommends",
               *linux_qualification.TAURI_APT_PACKAGES],
    "opensuse": ["zypper", "--non-interactive", "install", "--no-recommends",
                 "gcc", "gcc-c++", "make", "perl", "pkgconf-pkg-config", "pkgconfig(webkit2gtk-4.1)", "pkgconfig(libsoup-3.0)",
                 "pkgconfig(gtk+-3.0)", "pkgconfig(openssl)",
                 "pkgconfig(ayatana-appindicator3-0.1)", "pkgconfig(librsvg-2.0)",
                 "xdotool", "file"],
}


def libraries(capture, directory, machine):
    if machine in CONTAINERS:
        if machine == "opensuse":
            capture.run([*PRIVILEGED, "zypper", "--non-interactive", "install",
                         "--force-resolution", "gawk"], directory, timeout=900)
        if machine == "debian":
            apt_downloads.install(capture, directory, linux_qualification.TAURI_APT_PACKAGES)
        else:
            capture.run([*PRIVILEGED, *PACKAGES[machine]], directory, timeout=900)
    elif machine in ("linux", "linux-arm", "android"):
        apt_downloads.install(capture, directory, linux_qualification.TAURI_APT_PACKAGES)
    else:
        return
    capture.run(["pkg-config", "--exists", "gtk+-3.0", "webkit2gtk-4.1", "libsoup-3.0"],
                directory)


def _windows_perl(capture, directory, machine):
    if machine not in ("windows", "windows-arm"):
        return
    strawberry = Path(r"C:\Strawberry\perl\bin")
    if not (strawberry / "perl.exe").is_file():
        capture.run(["choco", "install", "-y", "--no-progress", "strawberryperl"],
                    directory, timeout=900)
    extra = [str(p) for p in (strawberry, Path(r"C:\Program Files\NASM")) if p.is_dir()]
    if extra:
        current = capture.environment.get("PATH", os.environ.get("PATH", ""))
        joined = os.pathsep.join(extra)
        capture.environment["PATH"] = f"{joined}{os.pathsep}{current}" if current else joined
    capture.run([str(strawberry / "perl.exe"), "-MLocale::Maketext::Simple", "-e", "1"],
                directory, timeout=60)


def prepare(capture, directory, machine):
    libraries(capture, directory, machine)
    _windows_perl(capture, directory, machine)
    if not shutil.which("rustup"):
        installer = directory / "rustup-init.sh"
        with urllib.request.urlopen("https://sh.rustup.rs", timeout=60) as response:
            data = response.read(1024 * 1024 + 1)
        assert len(data) <= 1024 * 1024
        installer.write_bytes(data)
        capture.run(["sh", str(installer), "-y", "--profile", "minimal",
                     "--default-toolchain", "1.99.1", "--no-modify-path"], directory, timeout=900)
        capture.environment["PATH"] = str(Path.home() / ".cargo/bin") + os.pathsep + os.environ["PATH"]
    capture.run(["rustup", "toolchain", "install", "1.99.1", "--profile", "minimal",
                 "--component", "rustfmt,clippy"], directory, timeout=900)
    assert b"1.99.1" in capture.run(["cargo", "+1.99.1", "--version"], directory)
    assert capture.run(["node", "--version"], directory).strip() == b"v24.22.1"
    if machine == "ios":
        info = json.loads(capture.run(["brew", "info", "--json=v2", "xcodegen"], directory))
        assert info["formulae"][0]["versions"]["stable"] == "2.49.0"
        capture.run(["brew", "install", "xcodegen"], directory, timeout=600)
        assert capture.run(["xcodegen", "--version"], directory).strip() == b"Version: 2.49.0"
    targets = {
        "ios": ("aarch64-apple-ios-sim",),
        "android": ("x86_64-linux-android", "aarch64-linux-android"),
        "linux": ("wasm32-unknown-unknown",),
        "linux-arm": ("wasm32-unknown-unknown",),
        "debian": ("wasm32-unknown-unknown",),
        "fedora": ("wasm32-unknown-unknown",),
        "opensuse": ("wasm32-unknown-unknown",),
        "arch": ("wasm32-unknown-unknown",),
    }.get(machine, ())
    if targets:
        capture.run(["rustup", "target", "add", *targets, "--toolchain", "1.99.1"], directory,
                    timeout=600)
