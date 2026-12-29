"""Source-free admission before the signing key is mapped into an acquisition step."""
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import public
import run
try:
    source = os.environ.get("KD_SOURCE", "made-up")
    run.guard(source, os.environ["KD_SYSTEM"], os.environ.get("KD_FAULTS", "").split() if source == "made-up" else [])
except public.Refused as error:
    public.say(code="POLICY-REFUSED", **{"class": "CI"}, rule=error.rule)
    sys.exit(1)
