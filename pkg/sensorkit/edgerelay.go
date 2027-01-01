package sensorkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

// Edge relay: the relay sensor inside a customer network carries sealed
// sync-feed objects between a mailbox and the platform, in connector_sync
// commands the platform signed (tool edge_sync). The mailboxes and their
// credentials are the host's (SENSOR_EDGE_MAILBOXES); a command names one
// by its name, never by URL or credential. The relay holds no link key.

// EdgeSyncTool is the tool name of an edge relay command.
const EdgeSyncTool = "edge_sync"

// EdgeRelayPayload is the payload of an edge relay command.
type EdgeRelayPayload struct {
	Provider string                `json:"provider"`
	Mailbox  string                `json:"mailbox"`
	Ferry    edgesync.FerryRequest `json:"ferry"`
}

// EdgeRelayOutput is the command's typed output.
type EdgeRelayOutput struct {
	Put   []string `json:"put,omitempty"`
	Pages int      `json:"pages"`
	Index bool     `json:"index"`
	Hello bool     `json:"hello"`
	More  bool     `json:"more,omitempty"`
}

// SyncUploader uploads fetched objects (client.Client).
type SyncUploader interface {
	UploadSyncObject(ctx context.Context, commandID, kind string, seq uint64, data []byte) error
}

var mailboxNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// EdgeRelay executes edge relay commands.
type EdgeRelay struct {
	Mailboxes map[string]mailbox.Mailbox
	Uploader  SyncUploader
	// Timeout bounds one command (default 10 minutes).
	Timeout time.Duration
}

// ErrEdgeRelay is wrapped by every refused command.
var ErrEdgeRelay = errors.New("sensorkit: edge relay command refused")

// Execute implements core.CommandExecutor. The command poller has already
// checked the platform's signature over the command and its payload.
func (r *EdgeRelay) Execute(ctx context.Context, cmd *core.Command) (*core.CommandExecutionResult, error) {
	start := time.Now()
	var p EdgeRelayPayload
	if cmd == nil || len(cmd.Payload) > 64<<20 || json.Unmarshal(cmd.Payload, &p) != nil {
		return nil, fmt.Errorf("%w: payload", ErrEdgeRelay)
	}
	if p.Provider != "edge" || !mailboxNameRe.MatchString(p.Mailbox) {
		return nil, fmt.Errorf("%w: provider or mailbox name", ErrEdgeRelay)
	}
	mb, ok := r.Mailboxes[p.Mailbox]
	if !ok {
		return nil, fmt.Errorf("%w: mailbox %q is not configured on this host (SENSOR_EDGE_MAILBOXES)", ErrEdgeRelay, p.Mailbox)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := edgesync.RunFerry(ctx, mb, p.Ferry)
	if err != nil {
		return nil, err
	}
	out := EdgeRelayOutput{Put: res.Put, More: res.More}
	if res.Hello != nil {
		if err := r.Uploader.UploadSyncObject(ctx, cmd.ID, client.SyncObjectHello, 1, res.Hello); err != nil {
			return nil, fmt.Errorf("edge relay: upload hello: %w", err)
		}
		out.Hello = true
	}
	if res.Index != nil {
		if err := r.Uploader.UploadSyncObject(ctx, cmd.ID, client.SyncObjectIndex, 1, res.Index); err != nil {
			return nil, fmt.Errorf("edge relay: upload index: %w", err)
		}
		out.Index = true
	}
	for _, o := range res.Pages {
		seq, err := pageSeq(p.Ferry.Token, o.Name)
		if err != nil {
			return nil, err
		}
		if err := r.Uploader.UploadSyncObject(ctx, cmd.ID, client.SyncObjectPage, seq, o.Data); err != nil {
			return nil, fmt.Errorf("edge relay: upload page %d: %w", seq, err)
		}
		out.Pages++
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return &core.CommandExecutionResult{DurationMs: time.Since(start).Milliseconds(), Output: raw}, nil
}

func pageSeq(token, name string) (uint64, error) {
	var seq uint64
	if _, err := fmt.Sscanf(name, "l/"+token+"/r/%020d", &seq); err != nil || seq == 0 || !syncfeed.ValidName(name) {
		return 0, fmt.Errorf("%w: page name", ErrEdgeRelay)
	}
	return seq, nil
}

// ServeEdgeRelay makes the sensor carry edge relay commands (connector_sync
// with provider "edge") for the mailboxes the host configured, and report the
// edge_sync tool: the platform only chooses a relay that reports it. Call
// before Run. A nil map means the host does not relay; an empty one means it
// does and has no mailbox yet. It never
// replaces a connector_sync handler the host already registered with
// HandleCommand: then it returns false and the host's handler stays (a
// later HandleCommand("connector_sync", ...) would replace this relay in
// turn, because HandleCommand keeps the last handler per type).
func (k *Kit) ServeEdgeRelay(mailboxes map[string]mailbox.Mailbox) bool {
	if mailboxes == nil || k.client == nil {
		return false
	}
	if _, taken := k.handlers["connector_sync"]; taken {
		return false
	}
	k.HandleCommand("connector_sync", &EdgeRelay{Mailboxes: mailboxes, Uploader: k.client})
	// The host's local policy still narrows what the sensor reports. The
	// error is impossible: the name and the kind are constants.
	if k.LocalPolicy().AllowsTool(EdgeSyncTool) {
		_ = k.Tools().Register(core.ToolSpec{Name: EdgeSyncTool, Kind: core.ToolKindCollector})
	}
	return true
}

var _ SyncUploader = (*client.Client)(nil)
