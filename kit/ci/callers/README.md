# Generic caller integration

Owner: CI maintainers. This concern composes trusted caller authority and the existing unit
result verifier. It contains no descriptor schema, planner, private catalogue or credential.
The deeper tests/fixtures folder keeps compatibility data beside its owning tests.

`validate.validate` is the single in-process candidate validation entry point. Pass independently
reviewed `Authority`, actual GitHub context, private `admission.Evidence`, and trusted workflow
job outcomes. It reuses `unit_results` for the exact manifest/result reconciliation and opaque
matrix; it never executes source commands. Acquisition, capture and seal job outcomes must
come from the maintained runner, never from source-authored receipts. Environment and named
credential-slot checks run before opening credentials inside each source-bearing job.

The source-free `templates/source-ci.yml` retains the existing dispatch API and full-SHA kit
reference. `templates/validate.yml` is the reusable legacy transport wrapper, prepared for L4's
workflow integration ownership. The caller directly invokes the canonical kit workflow today;
it must not point to an unpublished wrapper. It forwards explicit secrets; no secret inheritance,
checkout, cache, push or source execution is added here.

Run bounded synthetic checks:

```sh
python3 -B -m unittest discover -s kit/ci/callers/tests -p 'test_*.py' -v
```

Compatibility and qualification limits are specified in CONTRACT.md. Local fixtures do not
establish hosted environment precedence, real credential scope, encryption or org compliance.
