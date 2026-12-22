package sensorkit

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
)

// hostPrivateInterval is how often the kit looks whether the host's owner
// allowed or refused private targets. Checks of targets read the switch
// themselves; this only logs a change and refreshes the network report.
const hostPrivateInterval = 15 * time.Second

// watchHostPrivate says when the host's private-range switch changes
// (core.HostPrivateTargets), until ctx ends.
func (k *Kit) watchHostPrivate(ctx context.Context, every time.Duration) {
	last := core.HostPrivateTargets()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := core.HostPrivateTargets()
		if now == last {
			continue
		}
		last = now
		switch {
		case now.Allowed:
			_, _ = fmt.Fprintf(k.out, "Private networks: the host now allows them (%s).\n", now.Source)
		case now.Problem != "":
			_, _ = fmt.Fprintf(k.errw, "Warning: %s\n", now.Problem)
		default:
			_, _ = fmt.Fprintln(k.out, "Private networks: the host no longer allows them.")
		}
		k.rescopeNetwork()
	}
}
