"""Run unchanged declared Cargo argv on a real device using upstream Dinghy's runner."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from machines import mobile_driver as devices

TARGETS = {"ios": "aarch64-apple-ios-sim", "android": "x86_64-linux-android"}


def android_environment(env):
    toolchains = list(Path(env["ANDROID_NDK_HOME"]).glob("toolchains/llvm/prebuilt/linux-x86_64"))
    if len(toolchains) != 1:
        raise ValueError("unit-mobile-ndk")
    tools = toolchains[0] / "bin"
    env.update(CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=str(tools / "x86_64-linux-android35-clang"),
               CC_x86_64_linux_android=str(tools / "x86_64-linux-android35-clang"),
               AR_x86_64_linux_android=str(tools / "llvm-ar"))


def stop(emulator):
    emulator.terminate()
    try:
        emulator.wait(timeout=15)
    except subprocess.TimeoutExpired:
        emulator.kill()
        emulator.wait(timeout=5)


def android_device(cwd, env):
    android_environment(env)
    emulator = subprocess.Popen(["emulator", "-avd", env["MOBILE_ANDROID_AVD"],
        "-port", "5554", "-no-window", "-no-audio", "-no-snapshot", "-gpu",
        "swiftshader_indirect", "-accel", "on"], cwd=cwd, env=env)
    try:
        devices.command(["adb", "-s", "emulator-5554", "wait-for-device"], cwd, env, timeout=240)
        deadline = time.monotonic() + 240
        while devices.command(["adb", "shell", "getprop", "sys.boot_completed"],
                              cwd, env).strip() != b"1":
            if time.monotonic() >= deadline or emulator.poll() is not None:
                raise ValueError("unit-mobile-boot")
            time.sleep(2)
        return emulator
    except BaseException:
        stop(emulator)
        raise


def run(options):
    machine, cwd = options["machine"], Path.cwd()
    if machine not in TARGETS or not Path(options["tool"]).is_file():
        raise ValueError("unit-mobile-contract")
    env = devices.environment(options)
    env["PATH"] = str(Path(options["tool"]).parent) + os.pathsep + env["PATH"]
    devices.prepare_device(cwd, env, machine)
    emulator = None
    device = env.get("MOBILE_IOS_UDID", "emulator-5554")
    try:
        if machine == "ios":
            devices.command(["xcrun", "simctl", "boot", device], cwd, env)
            devices.command(["xcrun", "simctl", "bootstatus", device, "-b"], cwd, env)
        else:
            emulator = android_device(cwd, env)
        key = "CARGO_TARGET_" + TARGETS[machine].upper().replace("-", "_") + "_RUNNER"
        env[key] = "cargo dinghy -d " + device + " runner --"
        return subprocess.run(options["argv"], cwd=cwd, env=env, check=False).returncode
    finally:
        if machine == "ios":
            devices.command(["xcrun", "simctl", "shutdown", device], cwd, env)
        elif emulator is not None:
            stop(emulator)


if __name__ == "__main__":
    raise SystemExit(run(json.loads(Path(sys.argv[1]).read_bytes())))
