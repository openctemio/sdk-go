package sensorkit

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/conformance"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

func testJoin(t *testing.T) (string, pairing.Join) {
	t.Helper()
	j := pairing.Join{Organization: "acme", PlatformKey: pairing.Encode(bytes.Repeat([]byte{1}, 32)),
		JobSigningRoot: "SHA256:" + strings.Repeat("02", 32), CASHA256: []string{strings.Repeat("03", 32), strings.Repeat("04", 32)}}
	s, err := j.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s, j
}

// A setting beside the join value may repeat it, never contradict it.
func TestResolveJoin_NeverPicksBetweenTwoAnswers(t *testing.T) {
	s, j := testJoin(t)
	other := strings.Repeat("0a", 32)
	for name, c := range map[string]struct {
		set   JoinAnchors
		names string // the setting the error must name; "" no error
	}{
		"nothing else set":  {JoinAnchors{}, ""},
		"all repeated":      {JoinAnchors{j.PlatformKey, j.JobSigningRoot, strings.Join(j.CASHA256, ","), j.CASHA256[0]}, ""},
		"key with prefix":   {JoinAnchors{PlatformKey: "SHA256:" + j.PlatformKey}, ""},
		"one CA of two":     {JoinAnchors{CASHA256: strings.ToUpper(j.CASHA256[1])}, ""},
		"another key":       {JoinAnchors{PlatformKey: pairing.Encode(bytes.Repeat([]byte{9}, 32))}, EnvPlatformKey},
		"another root":      {JoinAnchors{JobSigningRoot: "SHA256:" + other}, EnvJobSigningRoot},
		"another CA":        {JoinAnchors{CASHA256: j.CASHA256[0] + "," + other}, EnvCASHA256},
		"another pinned CA": {JoinAnchors{CAFingerprint: other}, EnvCAFingerprint},
	} {
		got, err := ResolveJoin(s, c.set)
		if c.names == "" {
			if err != nil || got == nil || got.Organization != "acme" {
				t.Errorf("%s: %+v, %v", name, got, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.names) || ExitCode(err) != ExitUsage {
			t.Errorf("%s: %v, want a usage error naming %s", name, err, c.names)
		}
	}
	if j, err := ResolveJoin("  ", JoinAnchors{PlatformKey: "x"}); j != nil || err != nil {
		t.Errorf("no value: %+v, %v", j, err)
	}
	if _, err := ResolveJoin(s[:len(s)-3], JoinAnchors{}); !errors.Is(err, pairing.ErrJoinDamaged) || ExitCode(err) != ExitUsage {
		t.Errorf("cut value: %v", err)
	}
}

// A damaged value stops the sensor before it contacts anything.
func TestNew_DamagedJoinStopsTheSensor(t *testing.T) {
	f := conformance.NewFakePlatform(true)
	t.Cleanup(f.Close)
	opts, _, _ := baseOptions(t, f)
	opts.APIKey = ""
	s, _ := testJoin(t)
	t.Setenv(EnvJoin, s[:40])
	if _, err := New(opts); !errors.Is(err, pairing.ErrJoinDamaged) {
		t.Fatalf("err = %v", err)
	}
}

// The first start pairs with what the join value says.
func TestPairOptions_CarryTheJoinValue(t *testing.T) {
	s, j := testJoin(t)
	t.Setenv(EnvJoin, s)
	k := &Kit{out: &bytes.Buffer{}, errw: &bytes.Buffer{}}
	if err := k.resolveJoin(); err != nil {
		t.Fatal(err)
	}
	o := k.withJoin(identity.PairOptions{})
	if o.Organization != "acme" || o.PlatformKeyPin != j.PlatformKey || o.JobSigningRoot != j.JobSigningRoot {
		t.Fatalf("%+v", o)
	}
	// The sensor's own settings stay in force where they are set.
	o = k.withJoin(identity.PairOptions{PlatformKeyPin: "SHA256:" + j.PlatformKey})
	if o.PlatformKeyPin != "SHA256:"+j.PlatformKey {
		t.Fatalf("%+v", o)
	}
}

// The value comes from --join or from SENSOR_JOIN: a refusal names both, so
// the person finds the one that was used.
func TestJoinRefusals_NameBothWaysToGiveTheValue(t *testing.T) {
	for _, err := range []error{joinConflict("SENSOR_CA_SHA256"), pairing.ErrJoinDamaged, pairing.ErrJoinNewer} {
		if !strings.Contains(err.Error(), "--join or SENSOR_JOIN") {
			t.Errorf("%q does not name both", err)
		}
	}
}
