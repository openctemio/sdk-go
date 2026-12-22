### Added: DNS posture lookups on a shared sensor

- New package `pkg/dnsposture`: answers lookup jobs of capability `check.dns_posture@1` (contract package `dnsposture`). The contract's collector decides what is asked; the package is its DNS client (UDP, then TCP when an answer does not fit; EDNS0, DNSSEC and checking-disabled flags; a second try at the next resolver; 20 questions a second for all jobs together) and the job handler.
- A host without a readable resolver keeps its sensor: the lookups are off with one line that says why, unless they are required or a wrong resolver was set.
- A job is refused before anything is asked when its input names another domain than its signed target, a public suffix or a name below a registered domain. A name server with a private or reserved address is never dialed.
- `sensorkit.Kit.ServeDNSPosture`: a shared sensor with a pinned job-signing key serves them and reports the capability by default. New settings `SENSOR_DNS_POSTURE` (auto, 0, 1) and `SENSOR_DNS_RESOLVER` (addresses, comma separated; default: the host's resolvers).

### Changed: lookup jobs have one poller per capability

- A sensor that serves several lookup capabilities polls once per capability, and every poller answers all of them, so a slow job of one does not hold up another.
