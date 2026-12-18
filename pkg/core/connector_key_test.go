package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/contract/secretref"
)

const testIntegration = "0193a3f2-7c1e-7b4c-9d1a-2f6e8c4b5a44"

type connectorKeyFetcher struct {
	answer *secretref.Answer
	err    error
	asked  [][]string
}

func (f *connectorKeyFetcher) Secrets(_ context.Context, _, _ string, _ secretref.Set, refs []string) (*secretref.Answer, error) {
	f.asked = append(f.asked, refs)
	return f.answer, f.err
}

func connectorKeyRefMap() map[string]any {
	return map[string]any{"id": "c1", "kind": secretref.KindConnectorKey, "class": secretref.ClassTarget, "ref": testIntegration,
		"audience": []string{secretref.AudienceEndpoint}, "consumer": secretref.ConsumerConnector, "required": true, "local": "never"}
}

func connectorCtx(t *testing.T, verified bool, f SecretsFetcher, refs ...map[string]any) context.Context {
	t.Helper()
	b, err := json.Marshal(map[string]any{"scanner": "tenable_sc", secretref.PayloadField: map[string]any{"v": 1, "local": "never", "refs": refs}})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &Command{ID: "cmd-1", Payload: b, jobVerified: verified}
	js, err := JobSecretsFor(cmd, true, f)
	if err != nil {
		t.Fatalf("job secrets: %v", err)
	}
	return WithJobSecrets(context.Background(), js)
}

// SECURITY: the connector key comes only from a verified job's list, only
// for the integration the handler names; the platform's missing reason is
// surfaced, and no error carries the value.
func TestConnectorKeyFor(t *testing.T) {
	value := json.RawMessage(`{"access_key":"0123456789abcdef0123456789abcdef","secret_key":"fedcba9876543210fedcba9876543210"}`)
	f := &connectorKeyFetcher{answer: &secretref.Answer{Secrets: []secretref.Secret{{ID: "c1", Kind: secretref.KindConnectorKey,
		Value: value, Provenance: secretref.ProvenanceTenant}}}}
	ctx := connectorCtx(t, true, f, connectorKeyRefMap())
	k, err := ConnectorKeyFor(ctx, "sync", testIntegration)
	if err != nil || k.AccessKey != "0123456789abcdef0123456789abcdef" || k.SecretKey == "" {
		t.Fatalf("key %v err %v", k, err)
	}
	if len(f.asked) != 1 || len(f.asked[0]) != 1 || f.asked[0][0] != "c1" {
		t.Fatalf("asked %v", f.asked)
	}
	if f.answer.Secrets != nil {
		t.Fatal("the answer was not zeroed")
	}

	if _, err := ConnectorKeyFor(ctx, "sync", "0193a3f2-7c1e-7b4c-9d1a-2f6e8c4b5a99"); !errors.Is(err, ErrNoConnectorKey) {
		t.Fatalf("another integration: %v", err)
	}
	if _, err := ConnectorKeyFor(connectorCtx(t, true, f), "sync", testIntegration); !errors.Is(err, ErrNoConnectorKey) {
		t.Fatalf("no ref: %v", err)
	}
	// An unverified job's list is never used; a required ref refuses it.
	b, _ := json.Marshal(map[string]any{secretref.PayloadField: map[string]any{"v": 1, "local": "never", "refs": []any{connectorKeyRefMap()}}})
	if _, err := JobSecretsFor(&Command{ID: "cmd-1", Payload: b}, true, f); RefusalOf(err) == nil ||
		RefusalOf(err).Rule != RefusalRuleSecretsUnverified {
		t.Fatalf("unverified: %v", err)
	}

	missing := &connectorKeyFetcher{answer: &secretref.Answer{Missing: []secretref.Missing{{ID: "c1", Reason: secretref.MissingUndecryptable}}}}
	var me *ConnectorKeyMissingError
	if _, err := ConnectorKeyFor(connectorCtx(t, true, missing, connectorKeyRefMap()), "sync", testIntegration); !errors.As(err, &me) ||
		me.Reason != secretref.MissingUndecryptable {
		t.Fatalf("missing: %v", err)
	}
	refused := &connectorKeyFetcher{err: errors.New("command not found")}
	if _, err := ConnectorKeyFor(connectorCtx(t, true, refused, connectorKeyRefMap()), "sync", testIntegration); err == nil {
		t.Fatal("a refused fetch gave a key")
	}
	if strings.Contains(fmt.Sprint(k), "0123456789abcdef") {
		t.Fatal("the key printed")
	}
}
