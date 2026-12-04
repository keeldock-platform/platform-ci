"""Executable stand-ins for the two Go owners, matching their path contracts (no network)."""

CONTROL = '''#!{python}
import json, os, stat, sys
operation, source, target = sys.argv[1:4]
path = json.load(open(source))["path"]
if operation == "private-dir":
    parent = os.path.dirname(path)
    assert os.path.realpath(parent) == parent
    os.mkdir(path, 0o700)  # ci-kit custody.go PrivateDirectory: non-recursive
    with open(os.path.join(os.path.dirname(__file__), "owner-made.log"), "a") as log:
        log.write(path + "\\n")
elif operation == "private-tree":
    for root, names, files in os.walk(path):
        for name in [root] + [os.path.join(root, item) for item in names + files]:
            assert not os.path.islink(name) and os.lstat(name).st_mode & 0o077 == 0
json.dump({{"path": path}}, open(target, "w"))
'''

ACQUISITION = '''#!{python}
import json, os, subprocess, sys
state = os.environ["ACQUISITION_STATE"]
try:
    # trusted_acquisition.go: process.MakePrivateDir(state/capture/trusted-acquisition)
    os.mkdir(os.path.join(state, "capture", "trusted-acquisition"), 0o700)
except OSError:
    sys.stderr.write("FAIL CAPTURE_CREATE\\n")
    raise SystemExit(1)
root = os.path.join(state, "owned-source", "fixture")
subprocess.run(["git", "clone", "--quiet", os.environ["FIXTURE_SOURCE"], root], check=True)
with open(os.path.join(state, "acquired.pending"), "w") as ready:
    json.dump({{"root": root, "sha": os.environ["SOURCE_SHA"]}}, ready)
os.rename(os.path.join(state, "acquired.pending"), os.path.join(state, "acquired.json"))
sys.stdin.read()
'''
