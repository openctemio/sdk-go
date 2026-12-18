### Added: connector keys delivered per job

- `core.ConnectorKeyFor(ctx, task, integration)` fetches the job's `connector_key` secret (contract secretref): the API key pair of a system of the organization's own that a connector command reads, entered in the platform's console. It is listed only in a verified signed job, for the integration the handler names, fetched sealed for one task and zeroed after decoding. `ConnectorKeyRef` finds the ref; `ErrNoConnectorKey` and `ConnectorKeyMissingError` (with the platform's reason) say why there is none. Errors never carry the value.
- The contract module is updated so `connector_key` is a known kind: a sensor built on this SDK no longer refuses a job that requires it.
