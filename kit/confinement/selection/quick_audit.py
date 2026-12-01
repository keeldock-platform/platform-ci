"""Closed diagnostic expectation extension for the existing quick publication auditor."""

from . import binding


def decorate(expected, environment):
    chosen = binding.read(environment, ("linux",))
    if chosen["scope"] == "full":
        return expected
    public = {name: chosen[name] for name in ("scope", "platforms", "target_ids")}
    return dict(expected, selection=public, selection_sha256=binding.digest(chosen))


def base_expected(expected):
    if type(expected) is not dict or not ({"selection", "selection_sha256"} & set(expected)):
        return expected
    public = expected["selection"]
    if type(public) is not dict or set(public) != {"scope", "platforms", "target_ids"}:
        raise ValueError("diagnostic-expectation")
    if type(public["platforms"]) is not list or type(public["target_ids"]) is not list:
        raise ValueError("diagnostic-expectation")
    chosen = binding.selection.parse(",".join(public["platforms"]), ",".join(public["target_ids"]))
    if (public != {name: chosen[name] for name in public} or public["scope"] != "diagnostic"
            or public["platforms"] != ["linux"]
            or expected["selection_sha256"] != binding.digest(chosen)):
        raise ValueError("diagnostic-expectation")
    return {name: value for name, value in expected.items()
            if name not in ("selection", "selection_sha256")}
