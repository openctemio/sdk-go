### Added: the relay sensor carries edge sync objects

- A relay sensor inside a customer network runs the platform's signed `connector_sync` commands with provider `edge` (tool `edge_sync`): `Kit.ServeEdgeRelay` registers `sensorkit.EdgeRelay`, which writes the platform's sealed scope documents and pairing offers to a mailbox and uploads the edge's sealed pages, page index and hello with `Client.UploadSyncObject` (`PUT /api/v2/sensor/commands/{id}/sync-objects/{kind}/{seq}`). It holds no link key and cannot read or change what it carries.
- A command names a mailbox by name only. The host configures mailboxes in the file `SENSOR_EDGE_MAILBOXES` (JSON, 0600; `LoadEdgeMailboxes`): an S3-compatible bucket with key files, an HTTPS outbox with the relay's key file and the outbox certificate pinned at install, or a directory. Credentials never come from the platform; a file or secret readable by others is refused.
- Docs: docs/STABILITY.md, docs/SETTINGS.md
