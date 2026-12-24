package sensorkit

import (
	"fmt"
	"io"
	"time"

	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/health"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
)

// healthStartInterval is how long a start may take before its next report: it
// probes tools and loads content first.
const healthStartInterval = 5 * time.Minute

// Reasons of a refusal in the health file.
const (
	healthPairing  = "pairing"
	healthIdentity = client.ReasonIdentityRefused
)

func (k *Kit) newHealth() *health.Recorder {
	return health.NewRecorder(k.s.stateDir, func(format string, args ...any) {
		_, _ = fmt.Fprintf(k.errw, "Warning: "+format+"\n", args...)
	})
}

// reportHealth reports the start, then every heartbeat. A one-shot job
// (RunJob) reports nothing: its exit code says how it went.
func (k *Kit) reportHealth() {
	if k.jobID != "" {
		return
	}
	k.health.Set(health.Starting, "", 0, healthStartInterval)
	k.sensor.SetHeartbeatObserver(func(o core.HeartbeatOutcome) {
		reason := ""
		if k.client != nil {
			reason = k.client.TransportStatus().FallbackReason
		}
		state, why := heartbeatHealth(o, reason)
		k.health.Set(state, why, o.ActiveJobs, o.Next)
	})
}

// heartbeatHealth is the state after a heartbeat. transport is why the
// transport in use is not the first choice: identity_refused means that every
// call but the heartbeat is refused. The platform refuses a paused sensor's
// calls the same way, and a paused sensor is healthy. So is a disabled one
// here: protocol v2 answers its heartbeat like a paused sensor's, and v3 has
// no answer of its own for it either. A reason in the pause answer would let
// a sensor tell the two apart.
func heartbeatHealth(o core.HeartbeatOutcome, transport string) (health.State, string) {
	switch status := core.AuthFailureStatus(o.Err); {
	case status != 0:
		return health.Refused, fmt.Sprintf("http_%d", status)
	case o.Err != nil:
		return health.NotReached, ""
	case transport == client.ReasonIdentityRefused && !o.Paused:
		return health.Refused, healthIdentity
	}
	return health.Working, ""
}

// pairingHealth reports what a pairing waits for (PairOptions.OnWait).
func (k *Kit) pairingHealth(w identity.PairWait, next time.Duration) {
	state, reason := health.Starting, ""
	switch w {
	case identity.PairApproval:
		state = health.Waiting
	case identity.PairNotReached:
		state = health.NotReached
	case identity.PairRefused:
		state, reason = health.Refused, healthPairing
	case identity.PairBusy:
	}
	k.health.Set(state, reason, 0, next)
}

// HealthCommand runs `health [--live] [-state-dir DIR]`: it reads what the
// sensor on this host last reported about itself, contacts nothing, and
// returns the exit code (0 healthy, 1 not, 2 usage). bin is the program's name.
func HealthCommand(args []string, stdout, stderr io.Writer, bin string) int {
	return health.Command(args, stdout, stderr, bin, func(dir string) string { return ResolveStateDir(envOr(dir, EnvStateDir)) })
}
