### Fixed: a shared sensor works with its default settings

- A sensor enrolled as a shared sensor of the instance uses sensor protocol v2 and no longer asks for v3, which the platform serves only to an organization's sensors. Before, the refusal on v3 stopped everything but its heartbeat: it looked online but fetched no job, no lookup and no scanner content. `SENSOR_TRANSPORT=v2` works around this on earlier releases.
- `SENSOR_TRANSPORT=grpc` or `https` on a shared sensor is an error at start.
- An organization's sensor that the platform refuses on v3 still sends nothing over a weaker transport.
