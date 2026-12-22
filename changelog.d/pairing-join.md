### Added: a new sensor knows its organization and its platform before the first contact

- `SENSOR_JOIN` holds the join value of a console install command: the organization the sensor is for, the platform's pairing key, the job-signing root and the private CA fingerprints. It is not a secret. The sensor names the organization when it starts pairing, so only that organization can approve it, and refuses a platform with another key, signing root or CA. A damaged value, or a setting that contradicts it, stops the sensor with one sentence.
- A platform with several organizations refuses a sensor that names none; the sensor now says to copy the command from the right organization's console.
- A sensor that meets another platform than its command names waits before it tries again instead of restarting in a loop.
- For sensors built on the SDK: `pairing.Join`, `pairing.ParseJoin`, `sensorkit.ResolveJoin`, `sensorkit.TrustJoinCA` and `identity.PairOptions.Organization`. The platform reads the organization from release 0.34.0 on.

### Fixed: a private certificate authority is found through the configured proxy

- A sensor with `SENSOR_CA_SHA256` (or a join value that names a private CA) looked for the platform's CA with a direct connection, so behind `SENSOR_CONTROL_PROXY` it stayed untrusted. It now goes through the same proxy as every platform request.
