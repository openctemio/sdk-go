### Fixed: a shared sensor that starts before its token is registered no longer waits 15 minutes

- An installer can start the bundled sensor before it has registered the sensor's enrollment token with the platform. The platform refused the token, and the sensor waited 15 minutes before it tried again.
- After the first refusal the sensor now tries again after 15 to 30 seconds, and once more after 2.5 to 4 minutes. Only then does it wait 15 minutes, doubling up to 6 hours, as before. A restart does not start the short waits again.
- This is for the enrollment token of a shared sensor (`SENSOR_INSTANCE_ENROLLMENT_TOKEN`) while the sensor has no identity. Everything else that stops pairing, a refused organization token included, waits as before.
