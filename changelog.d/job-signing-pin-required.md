### Security: any job-signing pin makes signed jobs required

- A job-signing key or root set in the configuration (`SENSOR_JOB_SIGNING_KEYS`, `SENSOR_JOB_SIGNING_ROOT`, their `_FILE` forms or the kit options) now makes signed jobs required, like a pin taken at pairing: a command without a valid signed job is refused. `SENSOR_REQUIRE_SIGNED_JOBS=false` next to such a pin stops the start; `SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS=1` remains the development-only escape.
- A sensor that verifies signed jobs runs custom templates only through a verified signed job; the template-signing key path is used only by sensors that verify no job signature. `DefaultCommandExecutor.SetVerifiedTemplatesOnly` sets this for a custom executor.
