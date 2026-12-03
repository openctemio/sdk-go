package edgesync

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

// Ferry is the relay sensor's part: inside the customer network, in a job
// the platform signed, it writes the platform's sealed objects to the
// mailbox and brings back the edge's. It holds no link key and cannot read
// or change what it carries; the platform opens and verifies every object
// itself.

// FerryRequest is one ferry job.
type FerryRequest struct {
	// Token is the link's mailbox token (syncfeed.LinkToken): the relay
	// never learns the link id.
	Token string `json:"token"`
	// After is the last page the platform applied; pages after it are
	// fetched in order.
	After uint64 `json:"after"`
	// MaxPages and MaxBytes bound what one job brings back.
	MaxPages int `json:"max_pages"`
	MaxBytes int `json:"max_bytes"`
	// Hello asks for the edge's hello (pairing).
	Hello bool `json:"hello,omitempty"`
	// Put are the platform's sealed objects to write (scope documents under
	// Token, pairing offers).
	Put []Object `json:"put,omitempty"`
}

// Object is a named sealed object.
type Object struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// FerryResult is what the relay hands back.
type FerryResult struct {
	Pages []Object `json:"pages,omitempty"`
	Index []byte   `json:"index,omitempty"`
	Hello []byte   `json:"hello,omitempty"`
	// Put says, per object to write, "created", "exists" or "failed".
	Put []string `json:"put,omitempty"`
	// More is true when MaxPages or MaxBytes stopped the fetch.
	More bool `json:"more,omitempty"`
}

// Ferry bounds.
const (
	MaxFerryPages = 64
	MaxFerryBytes = 256 << 20
	MaxFerryPuts  = 8
)

var tokenRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrFerry is wrapped by every refused request.
var ErrFerry = errors.New("edgesync: ferry request refused")

func pageName(token string, seq uint64) string {
	return fmt.Sprintf("l/%s/r/%020d", token, seq)
}

// RunFerry carries one request. Writes go first, so a scope document that
// acknowledges pages and asks for a resync reaches the edge in the same
// cycle that reads its next pages.
func RunFerry(ctx context.Context, mb mailbox.Mailbox, req FerryRequest) (FerryResult, error) {
	var res FerryResult
	if !tokenRe.MatchString(req.Token) {
		return res, fmt.Errorf("%w: token", ErrFerry)
	}
	if req.MaxPages <= 0 || req.MaxPages > MaxFerryPages {
		req.MaxPages = MaxFerryPages
	}
	if req.MaxBytes <= 0 || req.MaxBytes > MaxFerryBytes {
		req.MaxBytes = MaxFerryBytes
	}
	if len(req.Put) > MaxFerryPuts {
		return res, fmt.Errorf("%w: too many objects to write", ErrFerry)
	}
	for _, o := range req.Put {
		// Only the platform's names, and only this link's (or an offer).
		if syncfeed.WriterOf(o.Name) != syncfeed.WriterPlatform ||
			(o.Name[0] == 'l' && o.Name[2:34] != req.Token) {
			return res, fmt.Errorf("%w: object name", ErrFerry)
		}
	}
	for _, o := range req.Put {
		err := mb.Create(ctx, o.Name, o.Data)
		switch {
		case err == nil:
			res.Put = append(res.Put, "created")
		case errors.Is(err, mailbox.ErrExists):
			res.Put = append(res.Put, "exists")
		default:
			res.Put = append(res.Put, "failed")
		}
	}
	if req.Hello {
		b, err := mb.Get(ctx, fmt.Sprintf("l/%s/h/%020d", req.Token, 1))
		if err != nil && !errors.Is(err, mailbox.ErrNotFound) {
			return res, err
		}
		res.Hello = b
	}
	idx, err := mb.Get(ctx, fmt.Sprintf("l/%s/i/%020d", req.Token, 1))
	if err != nil && !errors.Is(err, mailbox.ErrNotFound) {
		return res, err
	}
	res.Index = idx
	total := 0
	for seq := req.After + 1; ; seq++ {
		if len(res.Pages) >= req.MaxPages {
			res.More = true
			break
		}
		name := pageName(req.Token, seq)
		b, err := mb.Get(ctx, name)
		if errors.Is(err, mailbox.ErrNotFound) {
			break
		}
		if err != nil {
			return res, err
		}
		if total+len(b) > req.MaxBytes && len(res.Pages) > 0 {
			res.More = true
			break
		}
		total += len(b)
		res.Pages = append(res.Pages, Object{Name: name, Data: b})
	}
	return res, nil
}
