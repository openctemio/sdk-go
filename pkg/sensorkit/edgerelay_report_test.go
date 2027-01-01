package sensorkit

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

func relayTestKit() *Kit {
	return &Kit{handlers: map[string]core.CommandExecutor{}, client: &client.Client{},
		sensor: core.NewBaseSensor(&core.BaseSensorConfig{}, nil)}
}

func reportsEdgeSync(k *Kit) bool {
	rep := k.Tools().CapabilityReport(context.Background())
	return slices.ContainsFunc(rep.Tools, func(t core.ToolInfo) bool { return t.Name == EdgeSyncTool && t.Installed })
}

// The platform picks a relay by the tool it reports.
func TestServeEdgeRelayReportsTheTool(t *testing.T) {
	mb, err := mailbox.OpenDir(t.TempDir(), syncfeed.WriterPlatform)
	if err != nil {
		t.Fatal(err)
	}
	for name, boxes := range map[string]map[string]mailbox.Mailbox{
		"with a mailbox": {"e": mb},
		// An empty map: the host wants to relay and adds a mailbox later.
		"no mailbox yet": {},
	} {
		k := relayTestKit()
		if !k.ServeEdgeRelay(boxes) {
			t.Errorf("%s: relay not served", name)
		}
		if !reportsEdgeSync(k) {
			t.Errorf("%s: the sensor does not report %s", name, EdgeSyncTool)
		}
	}
	k := relayTestKit()
	if k.ServeEdgeRelay(nil) || reportsEdgeSync(k) {
		t.Error("a sensor with no relay setting must not serve or report the relay")
	}
}
