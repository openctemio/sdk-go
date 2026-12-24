### Added: a sensor reports its own health to a local file

- A running sensor writes `health.json` (0600) into its state directory on every heartbeat and while it pairs: starting, waiting for approval, working, refused, or platform not reached. It holds no address, name or key, and nothing is sent.
- `sensorkit.HealthCommand` reads it for a sensor's `health` command: one line, and exit code 1 when the platform refuses the sensor, has not been reached for more than 5 minutes with no job running, or the report is older than three heartbeats. `--live` fails only for the last one and is meant for liveness probes. New package `pkg/sensorkit/health`; new `core.BaseSensor.SetHeartbeatObserver` and `identity.PairOptions.OnWait`.
- When the state directory cannot be written the sensor warns once and goes on.

### Changed: a refused sensor says so once

- A rejected key is logged once when the rejection starts and once when it ends. Before, every further check logged the same line again. The same goes for a transport that stays refused.
