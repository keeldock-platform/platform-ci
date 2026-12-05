"""One booted device per source job for the android/ios venues, owned by the route."""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

from kit.ci import process_ownership, three_platform as owner
from . import mobile_child

CHILD = Path(__file__).with_name("devices_child.py")
MACHINES = {"android-emulator": "android", "ios-simulator": "ios"}
DEFAULT = {"android": "api35", "ios": "phone"}
UDID = re.compile(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}", re.I)
SERIAL = "emulator-5554"
ADB_HOST = "127.0.0.1"
ADB_PORT = 5037
ADB_READY_TIMEOUT = 15.0
ADB_RELEASE_TIMEOUT = 2.0
NAMES = ("ANDROID_SERIAL", "ANDROID_HOME", "ANDROID_SDK_ROOT", "KD_CI_SIMULATOR_UDID")


def java():
    return os.environ.get("JAVA_HOME_17_X64", os.environ.get("JAVA_HOME", ""))


def _stop_owned(owned):
    first = None
    for process in reversed(owned):
        for action in (process.terminate, process.close):
            try:
                action()
            except BaseException as error:
                first = first or error
    return first


def _adb_port():
    raw = os.environ.get("ANDROID_ADB_SERVER_PORT", "").strip()
    if not raw:
        return ADB_PORT
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("unit-device-adb-port")
    return port


def _adb_exited(owned):
    proc = getattr(owned, "process", None)
    return proc is not None and proc.poll() is not None


def _tcp_listening(port):
    try:
        with socket.create_connection((ADB_HOST, port), timeout=0.5):
            return True
    except OSError:
        return False


def _wait_adb_server(owned, port, timeout=None):
    deadline = time.monotonic() + (ADB_READY_TIMEOUT if timeout is None else timeout)
    while True:
        if _adb_exited(owned):
            raise ValueError("unit-device-adb-exited")
        if _tcp_listening(port):
            return
        if time.monotonic() >= deadline:
            raise ValueError("unit-device-adb-timeout")
        time.sleep(0.05)


def _wait_adb_released(port, timeout=None):
    deadline = time.monotonic() + (ADB_RELEASE_TIMEOUT if timeout is None else timeout)
    while _tcp_listening(port) and time.monotonic() < deadline:
        time.sleep(0.05)


class Devices:
    """Provision once, activate the device a slot's variant needs, close before sealing."""

    def __init__(self, capture, state, row, variants):
        self.capture, self.state, self.variants = capture, state, variants
        self.machine = MACHINES.get(row["platform"], "")
        self.active, self.owned, self.udid = None, [], ""
        self.adb_port = None
        self.path = None

    def options(self, action, **extra):
        return json.dumps(dict(action=action, machine=self.machine,
            sdk=os.environ.get("ANDROID_HOME", ""), java=java(), **extra))

    def child(self, action, timeout, **extra):
        return self.capture.run([sys.executable, str(CHILD), self.options(action, **extra)],
                                self.state, timeout=timeout)

    def variant(self, slot):
        return self.variants.get(slot) or DEFAULT[self.machine]

    def prepare(self):
        """Download and create every image the row needs; nothing is started yet."""
        if self.machine == "android":
            for variant in sorted({self.variant(slot) for slot in self.variants}):
                self.child("android-prepare", 1500, variant=variant)

    def activate(self, slot):
        if not self.machine:
            return
        variant = self.variant(slot)
        if variant == self.active:
            return
        self.deactivate()
        try:
            (self.android if self.machine == "android" else self.ios)(variant)
        except BaseException:
            self.deactivate()
            raise
        self.active = variant

    def android(self, variant):
        sdk, home = Path(os.environ["ANDROID_HOME"]), Path(java())
        port = _adb_port()
        base = owner.clean_environment()
        env = dict(base, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk), JAVA_HOME=str(home),
                   PATH=os.pathsep.join([str(home / "bin"), str(sdk / "platform-tools"),
                                         str(sdk / "emulator"), base["PATH"]]))
        if os.environ.get("ANDROID_ADB_SERVER_PORT", "").strip():
            env["ANDROID_ADB_SERVER_PORT"] = str(port)
        # The emulator and the adb server must outlive any one captured command (each capture
        # kills its process group), so the route owns both; stdio never reaches the public log.
        self.adb_port = port
        adb = process_ownership.start(
            ["adb", "server", "nodaemon"], cwd=self.state, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.owned.append(adb)
        _wait_adb_server(adb, port)
        self.owned.append(process_ownership.start(
            mobile_child.emulator_argv("ci-" + variant), cwd=self.state, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        self.child("android-ready", 600, variant=variant)
        self.path = self.capture.environment.get("PATH", os.environ["PATH"])
        self.capture.environment.update(ANDROID_SERIAL=SERIAL, ANDROID_HOME=str(sdk),
            ANDROID_SDK_ROOT=str(sdk),
            PATH=str(sdk / "platform-tools") + os.pathsep + self.path)

    def ios(self, variant):
        lines = self.child("ios-boot", 900, variant=variant).decode().split()
        if not lines or not UDID.fullmatch(lines[-1]):
            raise ValueError("unit-device-udid")
        self.udid = lines[-1]
        self.capture.environment["KD_CI_SIMULATOR_UDID"] = self.udid

    def _shutdown_ios(self, udid, best_effort=False):
        deadline = getattr(self.capture, "deadline", None)
        if isinstance(deadline, (int, float)):
            self.capture.deadline = max(deadline, time.monotonic() + 120)
        try:
            self.child("ios-shutdown", 120, udid=udid)
        except Exception:
            if not best_effort:
                raise
        finally:
            if isinstance(deadline, (int, float)):
                self.capture.deadline = deadline

    def deactivate(self, best_effort=False):
        """Stop the running device; a failed stop is raised after the environment is cleared."""
        udid, owned, adb_port = self.udid, self.owned, self.adb_port
        self.udid, self.owned, self.adb_port, self.active = "", [], None, None
        for name in NAMES:
            self.capture.environment.pop(name, None)
        if self.path is not None:
            self.capture.environment["PATH"], self.path = self.path, None
        first = _stop_owned(owned)
        if owned and adb_port is not None:
            _wait_adb_released(adb_port)
        if udid:
            try:
                self._shutdown_ios(udid, best_effort=best_effort)
            except BaseException as error:
                first = first or error
        if first is not None:
            raise first

    def close(self):
        self.deactivate(best_effort=True)
