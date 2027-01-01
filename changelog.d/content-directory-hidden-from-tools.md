### Fixed: the content directory is hidden from tools that were not given it

- A tool reads the content packs of its own task and no others. Its own packs stay readable wherever the data directory lies, also behind a symbolic link.
- Where the tool sandbox does not limit which files a tool reads (`SENSOR_SANDBOX=off`, no Landlock, not Linux), the sensor says so once at start and works as before.
