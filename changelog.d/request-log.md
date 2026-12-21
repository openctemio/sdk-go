### Added: a request log on the sensor

- New package `pkg/reqlog`: one line per request a job sent to a target (time, host, address, port, tool, and for plain HTTP the method, path and status), kept compressed and encrypted per organization on the sensor's own disk for 30 days, at most 1 GiB. The forwarder does not open TLS, so HTTPS lines carry no method, path or status. No bodies, headers or query strings; path segments that look like credentials are replaced.
- On for a daemon with a local store. `SENSOR_REQUEST_LOG=off` turns it off, `SENSOR_REQUEST_LOG_MAX_MB` sets the cap. The janitor removes expired and oldest logs, and half of the log when the disk is needed for results.
- For sensors built on the SDK: `CommandPoller.SetRequestLog`, `egress.Forwarder.Requests`, `localstore.JanitorConfig.RequestLogs`.
