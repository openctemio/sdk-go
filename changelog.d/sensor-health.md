### Added: a sensor reports its own health to a local file

- A running sensor writes `health.json` (0600) into its state directory on every heartbeat and while it pairs: starting, waiting for approval, working, refused, or platform not reached. It holds no address, name or key, and nothing is sent.
- `sensorkit.HealthCommand` reads it for a sensor's `health` command: one line, and exit code 1 when the platform refuses the sensor, has not been reached for more than 5 minutes with no job running, the report is older than three heartbeats, or there is no report. `--live` fails only for an old report and is meant for liveness probes. New package `pkg/sensorkit/health`; new `core.BaseSensor.SetHeartbeatObserver` and `identity.PairOptions.OnWait`.
- When the state directory cannot be written the sensor warns once and goes on.

### Changed: a refused sensor says so once a day

- A rejected key is logged when the rejection starts, once a day while it lasts, and when it ends. Before, every further check logged the same line again. The same goes for a transport that stays refused.
- A shared sensor asks for no lookup jobs while its key is rejected. It starts again when a heartbeat is accepted. New: `lookupjob.Config.Gate` and `KeyHint`.
