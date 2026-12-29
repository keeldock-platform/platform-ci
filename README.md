# App builds and tests

The `app-*` workflows build and test the app on GitHub's standard public runners. Start one by hand.
The default source is the made-up project in `kit/app/made-up`.

Nothing from a private source is printed. Output is sealed to the coordinator's key and kept one day.
`kit/app/why.py RUN` (or `latest`) downloads the sealed parts, opens them locally and names the cause.
`kit/app/dry_run.py FOLDER` runs the same stages on one computer with the made-up project.

## A risk that remains

There is no confinement inside the job. A hostile third-party dependency (a build script, a macro or a
test) runs with network access on a machine that holds the source, and could send that source out.
Standard runners give a job administrator rights, so such code could also read the job's read tokens
from the runner's own memory, although no later command gets them in its environment. A fresh machine
per job does not stop either. Locked versions, dependency review, and read tokens that cover one
repository each are the only limits.
