### Fixed: an edge relay sensor reports the edge_sync tool

- The platform only chooses a relay that reports `edge_sync`, and no sensor reported it. `ServeEdgeRelay` now
  registers it. A local policy whose `tools.allow` leaves it out still hides it.
- `ServeEdgeRelay` with an empty (not nil) map serves and reports the relay before any mailbox is added.
