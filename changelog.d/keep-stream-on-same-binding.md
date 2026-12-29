### Fixed: the control stream is no longer cut by the sensor's own transport check

- A sensor on the HTTPS binding negotiates the transport again from time to time (every 5 to 10 minutes while the platform offers no gRPC). When the answer was the same as before, it still replaced its clients and closed the control stream. It now keeps both, keeps the binding's start time, and writes no `transport:` line.
- A changed answer still replaces them, and so does the negotiation that follows repeated failures on the binding. Nothing to configure.
