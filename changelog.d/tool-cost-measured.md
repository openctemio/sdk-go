### Behaviour change: job slots follow what the tools really use

- A tool run through the tool host now reports its CPU time and peak memory
  to the sensor's cost history. Before, the history kept the built-in
  estimates, so a small host ran fewer jobs than it could.
- After 5 measured jobs of a tool its measured figures size the job slots;
  until then the higher of the measurement and the built-in estimate counts.
  A small host may run more jobs at once, up to the configured limit. Set
  `SENSOR_MAX_JOBS` to keep fewer.
- A job killed for lack of memory raises that tool's memory figure.
- New built-in estimates for `asn`, `rdap`, `dnsx-enum`, `reach-probe` and
  `refresh_content`.

### Added: metering a tool run outside a command

- `core.RecordTaskUsage` and `core.MeterProcessUsage`.
