"""Directory identity checks and launch-time handles for native command working roots."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys


def _identity(info):
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("unit-cwd")
    return info.st_dev, info.st_ino


def bind(project, relative):
    """Snapshot every component, including source-root ancestors, without following links."""
    path = project.joinpath(*relative.parts)
    paths = tuple(reversed(path.parents)) + (path,)
    identities = tuple(_identity(item.lstat()) for item in paths)
    return Directory(path, paths, identities)


@dataclass(frozen=True, repr=False)
class LaunchDirectory:
    path: Path
    descriptor: int

    @property
    def pass_fds(self):
        return (self.descriptor,)

    def __fspath__(self):
        return str(self.path)

    def __str__(self):
        return str(self.path)

    def launch(self, argv):
        driver = Path(__file__).with_name("cwd_launch.py")
        return [sys.executable, "-I", "-S", str(driver), str(self.descriptor), *argv]


@dataclass(frozen=True, repr=False)
class Directory:
    path: Path
    paths: tuple
    identities: tuple

    @contextmanager
    def pin(self):
        """Keep verified handles alive until Capture has launched and reaped its command."""
        with ExitStack() as resources:
            if os.name == "nt":
                _pin_windows(self, resources)
                yield self.path
            else:
                descriptor = _pin_posix(self, resources)
                yield LaunchDirectory(self.path, descriptor)


def _pin_windows(directory, resources):
    for path, expected in zip(directory.paths, directory.identities):
        resources.enter_context(_windows_handle(path))
        if _identity(path.lstat()) != expected:
            raise ValueError("unit-cwd-changed")


def _pin_posix(directory, resources):
    descriptor = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    for path, expected in zip(directory.paths, directory.identities):
        descriptor = os.open(str(path) if descriptor is None else path.name,
                             flags, dir_fd=descriptor)
        resources.callback(os.close, descriptor)
        if _identity(os.fstat(descriptor)) != expected:
            raise ValueError("unit-cwd-changed")
    return descriptor


@contextmanager
def _windows_handle(path):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes, close.restype = (wintypes.HANDLE,), wintypes.BOOL
    # Deny write/delete sharing: neither replacement nor reparse mutation can cross launch.
    handle = create(str(path), 0x80, 0x1, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "unit-cwd-open")
    try:
        yield
    finally:
        if not close(handle):
            raise OSError(ctypes.get_last_error(), "unit-cwd-close")
