package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/contract/secretref"
)

// Connector keys (contract secretref KindConnectorKey): the API key pair of
// a system of the organization's own that a connector command reads,
// entered in the platform's console instead of on the connector's host. The
// platform lists the ref in the signed job (consumer connector, audience
// endpoint, required, local never) and answers the per-task fetch, sealed to
// a single-use key, only to the sensor the organization chose for that
// integration. The command handler, never a tool process, receives the
// value: it must send it only to the endpoint the signed job names, never
// log it, and forget it when the task ends.

// ErrNoConnectorKey: the job lists no connector key for the integration,
// or its list is not verified.
var ErrNoConnectorKey = errors.New("the job carries no connector key for this integration")

// ConnectorKeyMissingError says the platform holds no value for the job's
// connector key (Reason is a secretref.Missing* reason).
type ConnectorKeyMissingError struct{ Reason string }

func (e *ConnectorKeyMissingError) Error() string {
	return fmt.Sprintf("the platform holds no connector key for this integration (%s)", e.Reason)
}

// ConnectorKeyRef returns the job's connector key ref for integration (the
// ref's Ref), from the verified secret list on ctx.
func ConnectorKeyRef(ctx context.Context, integration string) (secretref.Ref, bool) {
	set, ok := JobSecretsFrom(ctx).Set()
	if !ok || integration == "" {
		return secretref.Ref{}, false
	}
	for _, r := range set.Refs {
		if r.Kind == secretref.KindConnectorKey && r.Consumer == secretref.ConsumerConnector && r.Ref == integration {
			return r, true
		}
	}
	return secretref.Ref{}, false
}

// ConnectorKeyFor fetches the job's connector key for integration, for
// task. The value is the caller's to use for this task only. Errors never
// carry the value.
func ConnectorKeyFor(ctx context.Context, task, integration string) (secretref.ConnectorKey, error) {
	ref, ok := ConnectorKeyRef(ctx, integration)
	if !ok {
		return secretref.ConnectorKey{}, ErrNoConnectorKey
	}
	ans, err := JobSecretsFrom(ctx).Fetch(ctx, task, []string{ref.ID})
	if err != nil {
		return secretref.ConnectorKey{}, fmt.Errorf("connector key fetch: %w", err)
	}
	defer ZeroAnswer(ans)
	for _, m := range ans.Missing {
		if m.ID == ref.ID {
			return secretref.ConnectorKey{}, &ConnectorKeyMissingError{Reason: m.Reason}
		}
	}
	for _, s := range ans.Secrets {
		if s.ID != ref.ID || s.Kind != secretref.KindConnectorKey {
			continue
		}
		v, err := secretref.DecodeConnectorKey(s.Value)
		if err != nil {
			return secretref.ConnectorKey{}, errors.New("the platform's connector key is not valid")
		}
		return v, nil
	}
	return secretref.ConnectorKey{}, &ConnectorKeyMissingError{Reason: secretref.MissingNotSet}
}
