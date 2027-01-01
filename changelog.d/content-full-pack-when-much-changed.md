### Changed: a content pack that changed much is downloaded whole

- A new version of a content pack is fetched file by file only when at most 200 files and at most half of its bytes are missing. Otherwise the sensor downloads the pack in one request, instead of one request for each file.
