### Behaviour change: a configured job-signing pin requires signed jobs

- A job-signing key or root set in the configuration (`SENSOR_JOB_SIGNING_KEYS`, `SENSOR_JOB_SIGNING_ROOT`, their `_FILE` forms or the kit options) now makes signed jobs required, like a pin taken at pairing: a command without a valid signed job is refused.
- A sensor that verifies signed jobs runs custom templates only through a verified signed job; the template-signing key path is used only by sensors that verify no job signature. `DefaultCommandExecutor.SetVerifiedTemplatesOnly` sets this for a custom executor.

### Upgrade notes: pinned key with `SENSOR_REQUIRE_SIGNED_JOBS=false`

- A sensor that sets a job-signing key or root together with `SENSOR_REQUIRE_SIGNED_JOBS=false` now refuses to start. Remove the `false`. `SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS=1` remains a development-only escape.
