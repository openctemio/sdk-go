### Added: a registry of every setup check id the SDK reports

- `sensorkit.CheckRegistry()` lists each check id and code the SDK puts in a sensor's setup report, and `pkg/sensorkit/testdata/check-registry.json` is its golden copy. The platform reads that file in a contract test, so a check the platform catalog cannot explain is caught before release instead of showing "the platform does not know this check yet". A test fails when a `Check*` constant or a literal check code is not registered. Rules for new checks are in `docs/STABILITY.md`.
