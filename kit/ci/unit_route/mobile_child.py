"""Run unchanged declared Cargo argv on a real device using upstream Dinghy's runner."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from machines import mobile_driver as devices

TARGETS = {
    "ios": frozenset(("aarch64-apple-ios-sim",)),
    "android": frozenset(("x86_64-linux-android", "aarch64-linux-android")),
}
DINGHY_PLATFORMS = {
    "x86_64-linux-android": "auto-android-x86_64",
    "aarch64-linux-android": "auto-android-aarch64",
}


def dinghy_runner(tool, target, device):
    """Run iOS simulator binaries directly via simctl spawn; serialize Android Dinghy runs."""
    if target in TARGETS["ios"]:
        parts = [sys.executable, str(Path(__file__).resolve()), "--ios-sim", device, "--"]
    else:
        lock_path = Path(tool).parent / "dinghy-runner.lock"
        parts = [sys.executable, str(Path(__file__).resolve()), "--runner", str(lock_path), "--",
                 "cargo", "dinghy"]
        if target in DINGHY_PLATFORMS:
            parts.extend(["--platform", DINGHY_PLATFORMS[target]])
        parts.extend(["-d", device, "runner", "--"])
    if any(any(ch.isspace() for ch in part) for part in parts):
        raise ValueError("unit-mobile-runner")
    return " ".join(parts)


_DINGHY_SENTINEL = re.compile(rb"^FORWARD_RESULT_TO_DINGHY_BECAUSE_ADB_DOES_NOT=[0-9]+\r?\n?$")


def run_ios_sim(device, argv):
    if not device or not argv:
        raise ValueError("unit-mobile-runner")
    exe = str(Path(argv[0]).resolve())
    return subprocess.run(["xcrun", "simctl", "spawn", device, exe, *argv[1:]],
                          check=False).returncode


def run_locked(lock_path, argv):
    if len(argv) < 2 or argv[:2] != ["cargo", "dinghy"]:
        raise ValueError("unit-mobile-runner")
    listing = "--list" in argv
    import fcntl
    with open(lock_path, "a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE)
        assert proc.stdout is not None
        for line in proc.stdout:
            if _DINGHY_SENTINEL.fullmatch(line) or (listing and not line.strip()):
                continue
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        return proc.wait()


def target_from_argv(machine, argv):
    if "--target" not in argv or argv.count("--target") != 1:
        raise ValueError("unit-mobile-target")
    index = argv.index("--target") + 1
    if index == len(argv) or argv[index] not in TARGETS[machine]:
        raise ValueError("unit-mobile-target")
    return argv[index]


def android_environment(env):
    toolchains = list(Path(env["ANDROID_NDK_HOME"]).glob("toolchains/llvm/prebuilt/linux-x86_64"))
    if len(toolchains) != 1:
        raise ValueError("unit-mobile-ndk")
    tools = toolchains[0] / "bin"
    env.update(
        CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=str(tools / "x86_64-linux-android35-clang"),
        CC_x86_64_linux_android=str(tools / "x86_64-linux-android35-clang"),
        AR_x86_64_linux_android=str(tools / "llvm-ar"),
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=str(tools / "aarch64-linux-android35-clang"),
        CC_aarch64_linux_android=str(tools / "aarch64-linux-android35-clang"),
        AR_aarch64_linux_android=str(tools / "llvm-ar"),
    )


def ios_environment(env):
    """Avoid macOS libcurl HTTP/2 git-upload-pack stalls and SwiftPM cache maintenance races."""
    pairs = (
        ("http.version", "HTTP/1.1"),
        ("maintenance.auto", "false"),
        ("gc.auto", "0"),
    )
    count = int(env.get("GIT_CONFIG_COUNT", "0"))
    for key, value in pairs:
        env[f"GIT_CONFIG_KEY_{count}"] = key
        env[f"GIT_CONFIG_VALUE_{count}"] = value
        count += 1
    env["GIT_CONFIG_COUNT"] = str(count)


def stop(emulator):
    emulator.terminate()
    try:
        emulator.wait(timeout=15)
    except subprocess.TimeoutExpired:
        emulator.kill()
        emulator.wait(timeout=5)


def emulator_argv(avd):
    return ["emulator", "-avd", avd, "-port", "5554", "-no-window", "-no-audio", "-no-snapshot",
            "-gpu", "swiftshader_indirect", "-accel", "on"]


def wait_boot(cwd, env, alive=lambda: True):
    devices.command(["adb", "-s", "emulator-5554", "wait-for-device"], cwd, env, timeout=240)
    deadline = time.monotonic() + 240
    while devices.command(["adb", "shell", "getprop", "sys.boot_completed"],
                          cwd, env).strip() != b"1":
        if time.monotonic() >= deadline or not alive():
            raise ValueError("unit-mobile-boot")
        time.sleep(2)


def android_device(cwd, env):
    android_environment(env)
    emulator = subprocess.Popen(emulator_argv(env["MOBILE_ANDROID_AVD"]), cwd=cwd, env=env)
    try:
        wait_boot(cwd, env, lambda: emulator.poll() is None)
        return emulator
    except BaseException:
        stop(emulator)
        raise


def boot(machine, device, cwd, env):
    """Own a device only when the job has none; the route-owned device is never restarted."""
    if machine == "android":
        return android_device(cwd, env)
    devices.command(["xcrun", "simctl", "boot", device], cwd, env)
    devices.command(["xcrun", "simctl", "bootstatus", device, "-b"], cwd, env)
    return None


def run(options):
    machine, cwd = options["machine"], Path.cwd()
    if machine not in TARGETS or not Path(options["tool"]).is_file():
        raise ValueError("unit-mobile-contract")
    target = target_from_argv(machine, options["argv"])
    env = devices.environment(options)
    env["PATH"] = str(Path(options["tool"]).parent) + os.pathsep + env["PATH"]
    shared = options.get("device", "")
    if not shared:
        devices.prepare_device(cwd, env, machine)
    device = shared or env.get("MOBILE_IOS_UDID", "emulator-5554")
    emulator = None
    try:
        if not shared:
            emulator = boot(machine, device, cwd, env)
        elif machine == "android":
            android_environment(env)
        if machine == "ios":
            ios_environment(env)
        key = "CARGO_TARGET_" + target.upper().replace("-", "_") + "_RUNNER"
        env[key] = dinghy_runner(options["tool"], target, device)
        return subprocess.run(options["argv"], cwd=cwd, env=env, check=False).returncode
    finally:
        if not shared and machine == "ios":
            devices.command(["xcrun", "simctl", "shutdown", device], cwd, env)
        elif emulator is not None:
            stop(emulator)


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--ios-sim" and sys.argv[3] == "--":
        raise SystemExit(run_ios_sim(sys.argv[2], sys.argv[4:]))
    if len(sys.argv) >= 5 and sys.argv[1] == "--runner" and sys.argv[3] == "--":
        raise SystemExit(run_locked(sys.argv[2], sys.argv[4:]))
    raise SystemExit(run(json.loads(Path(sys.argv[1]).read_bytes())))
