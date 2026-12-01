"""Provider identity checks shared by the default and opt-in execution paths."""

import os
import re


def validate(source_mode):
    env = os.environ
    assert env.get("VALIDATION_MODE", "synthetic") in ("source", "synthetic")
    assert env.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch", "pull_request")
    assert env.get("GITHUB_REPOSITORY") == "keeldock-platform/platform-ci"
    assert env.get("GITHUB_REF", "").startswith(("refs/heads/", "refs/pull/"))
    for key in ("RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"):
        assert env.get(key, "").strip().lower() in ("", "0", "false")
    if source_mode:
        assert env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
        assert env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_REF_TYPE") == "branch"
        assert env.get("GITHUB_RUN_ATTEMPT") == "1"
        actor = env.get("REVIEWED_ACTOR")
        assert actor and env.get("GITHUB_ACTOR") == env.get("GITHUB_TRIGGERING_ACTOR") == actor
        for selected, reviewed in (("GITHUB_SHA", "REVIEWED_CONTROL_SHA"),
                                   ("SOURCE_SHA", "REVIEWED_SOURCE_SHA"),
                                   ("BASE_SHA", "REVIEWED_BASE_SHA")):
            assert re.fullmatch(r"[a-f0-9]{40}", env.get(selected, ""))
            assert env[selected] == env.get(reviewed)
        assert re.fullmatch(r"[a-f0-9]{64}", env.get("REVIEWED_SOURCE_MAP_SHA256", ""))
        assert env.get("SOURCE_READ_01") and env.get("SOURCE_MAP")
    else:
        assert not any(env.get(key) for key in
                       ("SOURCE_READ_01", "SOURCE_MAP", "SOURCE_READER_TOKEN"))
