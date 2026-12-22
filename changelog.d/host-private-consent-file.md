### Added: the host's owner can allow private networks with a file

- `sudo touch /etc/openctem/allow-private` on the sensor's host lets it scan private networks; removing the file refuses them again. The sensor follows it without a restart. It counts only when root owns the file and its directory and nobody else can write to them; otherwise it is ignored and the local policy report says why.
- `SENSOR_ALLOW_PRIVATE_TARGETS=1` works as before. `0` now refuses private targets even when the file exists. A local policy can still refuse them, and a policy's `allow_private: true` still needs the host's consent.
- The local policy report carries `allow_private_source` (`env` or `file`).
- It works where the sensor sees the host's `/etc/openctem`: the `docker run` commands that mount it, and a service on the host. Compose with its own policy folder, the multi-sensor kit, Kubernetes and Helm do not mount it; use `SENSOR_ALLOW_PRIVATE_TARGETS=1` there. The report says which one applies (`allow_private_file`).
- For sensors built on the SDK: `core.HostPrivateTargets` reads the switch, and `core.LiveScanTargetPolicy` is the default scan target policy that follows it. A sensor that builds its own `ScanTargetPolicy` sets `PrivateNow` to follow the file.
