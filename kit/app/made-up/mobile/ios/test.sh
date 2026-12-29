set -eu
device=$(xcrun simctl list devices available -j | python3 -c 'import json,sys
print(next(d["udid"] for group, items in sorted(json.load(sys.stdin)["devices"].items(), reverse=True) if ".iOS-" in group for d in items if d["name"].startswith("iPhone")))')
xcodebuild test -scheme MadeUp -destination "platform=iOS Simulator,id=$device" -derivedDataPath "$TMPDIR/derived" CODE_SIGNING_ALLOWED=NO
