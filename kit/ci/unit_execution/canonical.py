"""Private file composition with the actual ci-kit unit-control executable."""

import json
import os
from pathlib import Path

from kit.ci.unit_results.manifest import canonical

OPERATIONS = frozenset(("plan", "census", "reports", "result", "request", "tools", "registration",
                        "private-dir", "private-tree"))


class Control:
    def __init__(self, executable, capture, project):
        self.executable = Path(executable).absolute()
        self.capture, self.project, self.count = capture, Path(project).resolve(), 0
        if (not self.executable.is_file() or self.executable.is_symlink()
                or self.executable.resolve().is_relative_to(self.project)):
            raise ValueError("unit-control-executable")

    def call(self, operation, request):
        if operation not in OPERATIONS:
            raise ValueError("unit-control-operation")
        index, self.count = self.count, self.count + 1
        source = self.capture.directory / f"control-{index:05d}-input.json"
        target = self.capture.directory / f"control-{index:05d}-output.json"
        with source.open("xb") as output:
            os.chmod(source, 0o600)
            output.write(canonical(request))
        self.capture.run([str(self.executable), operation, str(source), str(target)],
                         self.capture.directory.parent, timeout=360)
        if (target.is_symlink() or not target.is_file() or target.stat().st_size > 8 * 1024 * 1024):
            raise ValueError("unit-control-output")
        def pairs(values):
            result = {}
            for key, value in values:
                if key in result:
                    raise ValueError("unit-control-output")
                result[key] = value
            return result
        try:
            return json.loads(target.read_bytes(), object_pairs_hook=pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, UnicodeError, RecursionError):
            raise ValueError("unit-control-output") from None
