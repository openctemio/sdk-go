### Fixed: a content update waits when the platform refuses it for its rate

- When the platform answers a content request with `429`, the sensor waits as long as `Retry-After` says and asks again, instead of giving up the update and downloading the whole pack. The wait has a random part, so sensors behind one address do not all come back in the same second.
- Every wait is bounded, whatever the header says or if it is missing: 15 seconds for one wait, 30 seconds for one request, 2 minutes for all packs of one sync. After that the update fails as before and the next sync tries again.
