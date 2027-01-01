package core

import "context"

// ProcessUsage is what the processes of one job used, as reported with
// RecordProcessState and RecordTaskUsage.
type ProcessUsage struct {
	// CPUSeconds is the CPU time of all the processes.
	CPUSeconds float64
	// PeakRSSBytes is the largest peak resident memory of one process.
	PeakRSSBytes int64
	// OutOfMemory says a process was killed for lack of memory.
	OutOfMemory bool
}

// MeterProcessUsage returns a context that collects the usage recorded
// under it, and a function that reads the totals. The command poller meters
// every command itself; use this to meter a tool run outside a command.
func MeterProcessUsage(ctx context.Context) (context.Context, func() ProcessUsage) {
	ctx, r := withUsageRecorder(ctx)
	return ctx, func() ProcessUsage {
		cpu, peak, killed := r.sample()
		return ProcessUsage{CPUSeconds: cpu, PeakRSSBytes: peak, OutOfMemory: killed}
	}
}
