// Package example is the skeleton of a source adapter: it maps a list of
// "vendor" records (here read from a JSON document; a real adapter calls the
// vendor's API from the host it runs on) to CTIS with the edgesync mapping
// helpers. Copy it to start an adapter, then make conformance.Run pass.
//
// Stability: Experimental (docs/STABILITY.md).
package example

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	ctis "github.com/openctemio/ctis/v2"
	"github.com/openctemio/sdk-go/pkg/edgesync"
)

// Record is one vendor record.
type Record struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Issue    string `json:"issue,omitempty"`
	Severity string `json:"severity,omitempty"`
	CVE      string `json:"cve,omitempty"`
}

// Source is the example adapter.
type Source struct {
	Records []Record
	Now     func() time.Time
}

// Describe implements edgesync.Source.
func (s *Source) Describe() edgesync.Manifest {
	return edgesync.Manifest{
		ID: "example.static", Name: "Example adapter", Version: "1.0.0",
		Emits:        []string{"domain_name", "service", "finding"},
		Capabilities: []string{"discover.subdomains@1"},
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{"api_url":{"type":"string","format":"uri"},"api_key":{"type":"string","writeOnly":true}}}`),
		RateLimit:    edgesync.RateLimit{PerSecond: 2, Burst: 5},
		Label:        "Example adapter",
	}
}

// Pull implements edgesync.Source. The cursor is the count of records
// already returned.
func (s *Source) Pull(_ context.Context, run edgesync.Run, _ []byte) (edgesync.Batch, []byte, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	r := ctis.NewReport()
	r.Metadata.GeneratedAt = now().UTC()
	r.Metadata.Channel = ctis.ChannelCollector
	r.Tool = &ctis.Tool{Name: "example-adapter", Version: "1.0.0"}
	seen := map[string]bool{}
	for _, rec := range s.Records {
		if !run.Scope.InScope(rec.Host) {
			continue // an adapter works only inside the signed scope
		}
		host, err := edgesync.DomainAsset(rec.Host)
		if err != nil {
			continue
		}
		target := host
		if rec.Port > 0 {
			if target, err = edgesync.ServiceAsset(host.Value, rec.Port, "tcp"); err != nil {
				continue
			}
		}
		for _, a := range []ctis.Asset{host, target} {
			if !seen[a.ID] {
				seen[a.ID] = true
				r.Assets = append(r.Assets, a)
			}
		}
		if rec.Issue != "" {
			f := ctis.Finding{
				Type: ctis.FindingTypeVulnerability, Title: rec.Issue, Severity: edgesync.Severity(rec.Severity),
				AssetRef: target.ID, Fingerprint: fmt.Sprintf("example:%s:%s", target.Value, rec.Issue),
			}
			if cve := edgesync.CVE(rec.CVE); cve != "" {
				f.Vulnerability = &ctis.VulnerabilityDetails{IDs: []ctis.VulnerabilityID{{Type: ctis.VulnerabilityIDCVE, ID: cve}}}
			}
			r.Findings = append(r.Findings, f)
		}
	}
	return edgesync.Batch{Reports: []*ctis.Report{r}, Complete: true}, []byte(fmt.Sprint(len(s.Records))), nil
}
