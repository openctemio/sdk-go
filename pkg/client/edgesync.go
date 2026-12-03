package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/openctemio/contract/syncfeed"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
)

// Sync object kinds a relay sensor uploads for an edge_sync command.
const (
	SyncObjectPage  = "page"
	SyncObjectIndex = "index"
	SyncObjectHello = "hello"
)

// UploadSyncObject uploads one sealed sync-feed object the relay fetched
// for a command (api RFC on external attack-surface sync): PUT
// /api/v2/sensor/commands/{id}/sync-objects/{kind}/{seq}. The object is
// opaque to the sensor; the platform opens and verifies it.
func (c *Client) UploadSyncObject(ctx context.Context, commandID, kind string, seq uint64, data []byte) error {
	switch kind {
	case SyncObjectPage, SyncObjectIndex, SyncObjectHello:
	default:
		return errors.New("upload: unknown sync object kind")
	}
	if len(data) == 0 || len(data) > syncfeed.MaxObject {
		return errors.New("upload: sync object size out of bounds")
	}
	sum := sha256.Sum256(data)
	u := fmt.Sprintf("%s%s%s/%s/sync-objects/%s/%d", c.baseURL, protov2.PathPrefix, protov2.CommandsPath, url.PathEscape(commandID), kind, seq)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	resp, err := c.doContent(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return feedRelayStatus(resp)
}
