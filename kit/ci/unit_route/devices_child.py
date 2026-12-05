"""Captured device steps: every output inherits the encrypted capture pipes."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mobile_child
from machines import mobile_driver as devices


def android_ready(cwd, env, variant):
    """Boot completion, exact API level, and native + translated ABIs read from the device."""
    mobile_child.android_environment(env)
    mobile_child.wait_boot(cwd, env)
    api = devices.command(["adb", "-s", "emulator-5554", "shell", "getprop",
                           "ro.build.version.sdk"], cwd, env).strip()
    if api != devices.android_api(variant).encode():
        raise ValueError("unit-device-api")
    abis = devices.command(["adb", "-s", "emulator-5554", "shell", "getprop",
                            "ro.product.cpu.abilist"], cwd, env).decode().strip().split(",")
    if not set(devices.android_required_abis(variant)) <= set(abis):
        raise ValueError("unit-device-abi")


def ios_boot(cwd, env, variant):
    devices.prepare_device(cwd, env, "ios", variant)
    udid = env["MOBILE_IOS_UDID"]
    devices.command(["xcrun", "simctl", "boot", udid], cwd, env)
    devices.command(["xcrun", "simctl", "bootstatus", udid, "-b"], cwd, env)
    devices.command(["xcrun", "simctl", "getenv", udid, "SIMULATOR_MODEL_IDENTIFIER"],
                    cwd, env, timeout=120)
    sys.stdout.write("\n" + udid + "\n")
    sys.stdout.flush()


def run(options):
    action, cwd = options["action"], Path.cwd()
    env = devices.environment(options)
    if action == "android-prepare":
        devices.prepare_device(cwd, env, "android", options["variant"])
    elif action == "android-ready":
        android_ready(cwd, env, options["variant"])
    elif action == "ios-boot":
        ios_boot(cwd, env, options["variant"])
    elif action == "ios-shutdown":
        devices.command(["xcrun", "simctl", "shutdown", options["udid"]], cwd, env)
    else:
        raise ValueError("unit-device-action")


if __name__ == "__main__":
    run(json.loads(sys.argv[1]))
