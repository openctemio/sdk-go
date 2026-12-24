### Fixed: a sensor finishes pairing when the platform's answer is lost

- When the answer to a pairing step does not arrive (a timeout, a closed connection, a 5xx), the sensor repeats that step, also after a restart. Before, a single-use enrollment token could be used up without a sensor to show for it: the platform had created the sensor, but the sensor started over and was refused.
- The log says so: `The platform's answer was lost. Trying again with the same token until 14:20 UTC.`
- Repeating the first step needs platform v0.36.2 or later. An older platform refuses the used token, as before; create a new one there.
- `identity/pairing.json` is now written before the second step and has a new field, `reveal_unanswered`. A file of an older release is read as before.
