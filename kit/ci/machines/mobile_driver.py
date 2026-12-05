"""Mobile child driver: all command output inherits the parent's encrypted capture pipes."""

import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import time


def command(argv, cwd, env, timeout=600):
    query = (argv[0] == "xcrun" and any(item in argv for item in ("list", "create"))
             or argv[0] == "adb" and "shell" in argv
             or Path(argv[0]).name in ("aapt", "aapt2") and "badging" in argv)
    result = subprocess.run(argv, cwd=cwd, env=env, check=True, timeout=timeout,
                            stdout=subprocess.PIPE if query else None)
    if query:
        sys.stdout.buffer.write(result.stdout)
    return result.stdout or b""


def environment(options):
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.99.1", GITHUB_ACTIONS="true")
    if options["machine"] == "android":
        sdk, java = Path(options["sdk"]), Path(options["java"])
        assert sdk.is_absolute() and sdk.is_dir() and java.is_absolute() and java.is_dir()
        ndks = sorted((sdk / "ndk").glob("*"))
        assert ndks
        env.update(ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk),
                   NDK_HOME=str(ndks[-1]), ANDROID_NDK_HOME=str(ndks[-1]), JAVA_HOME=str(java))
        env["PATH"] = os.pathsep.join([str(java / "bin"), str(sdk / "platform-tools"),
                                      str(sdk / "emulator"), env["PATH"]])
    return env


def tauri(app, arguments, env, timeout=600):
    package = json.loads((app / "package.json").read_text())
    assert package["scripts"]["tauri"] == "tauri"
    return command(["npm", "run", "tauri", "--", *arguments], app, env, timeout=timeout)


def android_acceleration(app, env):
    command(["stat", "-c", "%a:%u:%g", "/dev/kvm"], app, env, timeout=30)
    for argv in (("udevadm", "control", "--reload-rules"),
                 ("udevadm", "trigger", "--name-match=kvm"),
                 ("udevadm", "settle"), ("chmod", "a+rw", "/dev/kvm")):
        command(["sudo", "-n", *argv], app, env, timeout=60)
    command(["stat", "-c", "%a:%u:%g", "/dev/kvm"], app, env, timeout=30)
    command(["emulator", "-accel-check"], app, env, timeout=60)


ANDROID_IMAGE_PINS = json.loads(
    Path(__file__).with_name("android-image-pins.json").read_text(encoding="utf-8")
)


def android_image_pin(variant):
    """Return the pinned API 30+ x86_64 Google APIs image metadata for variant."""
    key = "api35" if variant is None else variant
    if type(key) is not str or key not in ANDROID_IMAGE_PINS:
        raise ValueError("unit-device-variant")
    return ANDROID_IMAGE_PINS[key]


def android_api(variant):
    """apiNN selects a pinned API 30+ system image; no variant keeps the API 35 device."""
    return android_image_pin(variant)["api"]


def android_required_abis(variant):
    """Return the native x86_64 ABI plus translated ARM64 ABI required on the booted emulator."""
    pin = android_image_pin(variant)
    return (pin["abi"], *pin["translated_abis"])


def verify_android_image(sdk, pin):
    """Fail closed if sdkmanager installed an unpinned system-image revision or ABI/tag."""
    props_path = Path(sdk).joinpath(*pin["package"].split(";")) / "source.properties"
    if not props_path.is_file():
        raise ValueError("unit-device-image-pin")
    props = {}
    for line in props_path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            props[key.strip()] = value.strip()
    expected = {
        "Pkg.Revision": pin["revision"],
        "AndroidVersion.ApiLevel": pin["api"],
        "SystemImage.TagId": pin["tag"],
        "SystemImage.Abi": pin["abi"],
    }
    if any(props.get(key) != value for key, value in expected.items()):
        raise ValueError("unit-device-image-pin")


def prepare_android(app, env, variant):
    pin = android_image_pin(variant)
    manager = Path(env["ANDROID_HOME"]) / "cmdline-tools/latest/bin"
    image = pin["package"]
    command([str(manager / "sdkmanager"), "emulator", image], app, env)
    verify_android_image(env["ANDROID_HOME"], pin)
    android_acceleration(app, env)
    name = "ci" if variant is None else "ci-" + variant
    command([str(manager / "avdmanager"), "create", "avd", "--force", "--name", name,
             "--package", image, "--device", "pixel_6"], app, env)
    env["MOBILE_ANDROID_AVD"] = name


def ios_family(variant):
    """Map an iOS variant to its simulator family, failing closed on unknown values."""
    if variant in (None, "phone", "iphone"):
        return "iPhone"
    if variant in ("tablet", "ipad"):
        return "iPad"
    raise ValueError("unit-device-variant")


def prepare_device(app, env, machine, variant=None):
    """Choose or create the machine's device; an iOS variant selects iPhone or iPad."""
    if machine == "android":
        return prepare_android(app, env, variant)
    family = ios_family(variant)
    data = json.loads(command(["xcrun", "simctl", "list", "devices", "available", "-j"],
                              app, env))
    devices = [device["udid"] for key, devices in data["devices"].items()
               if "iOS" in key for device in devices
               if device["isAvailable"] and device["state"] == "Shutdown"
               and (variant is None or device["name"].startswith(family))]
    if devices:
        env["MOBILE_IOS_UDID"] = devices[0]
        return
    runtimes = json.loads(command(["xcrun", "simctl", "list", "runtimes", "-j"], app, env))
    types = json.loads(command(["xcrun", "simctl", "list", "devicetypes", "-j"], app, env))
    runtime = next(item["identifier"] for item in runtimes["runtimes"]
                   if item["isAvailable"] and item["name"].startswith("iOS "))
    kind = next(item["identifier"] for item in types["devicetypes"]
                if item["name"].startswith(family + " "))
    env["MOBILE_IOS_UDID"] = command(
        ["xcrun", "simctl", "create", "CI", kind, runtime], app, env).decode().strip()


def ios(app, env):
    command(["xcode-select", "-p"], app, env)
    command(["xcodebuild", "-version"], app, env)
    try:
        tauri(app, ["ios", "init", "--ci"], env)
    except subprocess.CalledProcessError:
        spec = app / "src-tauri/gen/apple/project.yml"
        assert spec.is_file()
        command(["xcodegen", "generate", "--spec", str(spec)], spec.parent, env)
        raise
    tauri(app, ["ios", "build", "--debug", "--no-sign", "--target", "aarch64-sim", "--ci",
                "--", "--locked"], env, timeout=1800)
    data = json.loads(command(["xcrun", "simctl", "list", "devices", "available", "-j"],
                              app, env))
    device = next(device["udid"] for key, devices in data["devices"].items()
                  if "iOS" in key for device in devices if device["isAvailable"])
    products = list((app / "src-tauri/gen/apple/build").rglob("*.app"))
    assert len(products) == 1
    bundle = plistlib.loads((products[0] / "Info.plist").read_bytes())["CFBundleIdentifier"]
    try:
        command(["xcrun", "simctl", "boot", device], app, env)
        command(["xcrun", "simctl", "bootstatus", device, "-b"], app, env)
        command(["xcrun", "simctl", "install", device, str(products[0])], app, env)
        command(["xcrun", "simctl", "launch", device, bundle], app, env)
        time.sleep(5)
        processes = command(["xcrun", "simctl", "spawn", device, "launchctl", "list"], app, env)
        assert bundle.encode() in processes
    finally:
        command(["xcrun", "simctl", "shutdown", device], app, env)


def android(app, env):
    prepare_device(app, env, "android")
    tauri(app, ["android", "init", "--ci"], env)
    gradle = app / "src-tauri/gen/android/app/build.gradle.kts"
    assert gradle.is_file()
    with gradle.open("a") as output:
        output.write('\nandroid { defaultConfig { ndk { abiFilters.clear(); '
                     'abiFilters.add("x86_64") } } }\n')
    properties = app / "src-tauri/gen/android/gradle.properties"
    with properties.open("a") as output:
        output.write("\nabiList=x86_64\narchList=x86_64\ntargetList=x86_64\n")
    tauri(app, ["android", "build", "--debug", "--target", "x86_64", "--apk", "--ci"], env,
          timeout=1800)
    apks = list((app / "src-tauri/gen/android/app/build/outputs/apk").rglob("*.apk"))
    assert len(apks) == 1
    bundle, activity = android_identity(apks[0], app, env)
    emulator = subprocess.Popen(["emulator", "-avd", "ci", "-no-window", "-no-audio",
                                 "-no-snapshot", "-gpu", "swiftshader_indirect", "-accel", "on"],
                                cwd=app, env=env)
    try:
        command(["adb", "wait-for-device"], app, env, timeout=240)
        deadline = time.monotonic() + 240
        while command(["adb", "shell", "getprop", "sys.boot_completed"], app, env).strip() != b"1":
            assert time.monotonic() < deadline and emulator.poll() is None
            time.sleep(2)
        command(["adb", "install", "-r", str(apks[0])], app, env)
        launched = command(["adb", "shell", "am", "start", "-W", "-n", bundle + "/" + activity],
                           app, env)
        assert b"Status: ok" in launched
        time.sleep(5)
        assert command(["adb", "shell", "pidof", bundle], app, env).strip()
    finally:
        emulator.terminate()
        try:
            emulator.wait(timeout=15)
        except subprocess.TimeoutExpired:
            emulator.kill()
            emulator.wait(timeout=5)


def android_identity(apk, app, env):
    tools = sorted((Path(env["ANDROID_HOME"]) / "build-tools").glob("*/aapt"))
    assert tools
    badging = command([str(tools[-1]), "dump", "badging", str(apk)], app, env).decode("utf-8")
    package = re.search(r"(?m)^package: name='([A-Za-z0-9_.]+)'", badging)
    activity = re.search(r"(?m)^launchable-activity: name='([A-Za-z0-9_.]+)'", badging)
    assert package and activity
    return package[1], activity[1]


def main(options):
    app, machine = Path(options["app"]), options["machine"]
    assert machine in ("ios", "android")
    env = environment(options)
    if options["synthetic"]:
        (ios if machine == "ios" else android)(app, env)
    else:
        prepare_device(app, env, machine)
        command(["bash", str(app / "scripts/mobile-ci.sh"), machine], app, env, timeout=2400)


if __name__ == "__main__":
    main(json.loads(sys.argv[1]))
