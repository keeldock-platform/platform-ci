"""Trusted POSIX exec trampoline: enter the inherited directory before candidate code."""

import os
import sys


def main():
    descriptor = int(sys.argv[1])
    argv = sys.argv[2:]
    os.fchdir(descriptor)
    os.close(descriptor)
    os.execvpe(argv[0], argv, os.environ)


if __name__ == "__main__":
    main()
