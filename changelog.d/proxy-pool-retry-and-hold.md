### Fixed: a flaky proxy no longer turns into coverage gaps

- `egress/upstream`: a connection the proxy failed to set up is tried once more through the same endpoint after a random 200 to 500 ms pause, and counts against the endpoint only if that retry fails too. A target's answer, a proxy authentication failure and a CONNECT reply that never came are not retried.
- The job-local breaker of a pool's only usable endpoint opens for 3 s (doubling to 30 s) instead of 30 s (doubling to 10 min), and while every endpoint's breaker is open a new connection waits for the first one due to half-open (at most 10 s, never past its dial deadline) instead of failing at once. Connections still never go direct.
- Measured with a simulated one-proxy pool that fails about 2 % of the connections it sets up (single refusals plus short bursts): 49 % of 20 000 connections were lost before, 0.05 % after.
