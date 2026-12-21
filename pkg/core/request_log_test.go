package core

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/sdk-go/pkg/reqlog"
)

// The job's request log is opened under the organization its signed job
// names, and a log that cannot be opened leaves the job as it was.
func TestCommandPoller_RequestLogPerOrganization(t *testing.T) {
	plain := keySealer{}
	st, err := reqlog.Open(reqlog.Options{Dir: t.TempDir(), Sealer: func(string) (reqlog.Sealer, error) { return plain, nil }})
	if err != nil {
		t.Fatal(err)
	}
	p := &CommandPoller{}
	cmd := &Command{ID: "c1", jobTenant: "org-a"}
	if ctx, done := p.withRequestLog(context.Background(), cmd); reqlog.FromContext(ctx) != nil {
		t.Error("a writer without a request log")
	} else {
		done()
	}
	var tenant string
	p.SetRequestLog(func(org, id string) (*reqlog.Writer, error) { tenant = org; return st.Writer(org, id) })
	ctx, _, _, done := p.withJobRecorders(context.Background(), cmd)
	w := reqlog.FromContext(ctx)
	w.Add(reqlog.Entry{Host: "app.example.com"})
	done()
	w.Add(reqlog.Entry{Host: "app.example.com"}) // the job ended
	if tenant != "org-a" || w.Lines() != 1 {
		t.Errorf("tenant %q, %d lines", tenant, w.Lines())
	}
	p.SetRequestLog(func(string, string) (*reqlog.Writer, error) { return nil, errors.New("disk") })
	ctx, done = p.withRequestLog(context.Background(), cmd)
	reqlog.FromContext(ctx).Add(reqlog.Entry{Host: "app.example.com"})
	done()
}

type keySealer struct{}

func (keySealer) Seal(_ string, b []byte) ([]byte, error) { return b, nil }
func (keySealer) Open(_ string, b []byte) ([]byte, error) { return b, nil }
