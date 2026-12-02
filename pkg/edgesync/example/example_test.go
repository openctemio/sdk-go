package example

import (
	"testing"

	"github.com/openctemio/sdk-go/pkg/edgesync/conformance"
)

func TestConformance(t *testing.T) {
	conformance.Run(t, &Source{Records: []Record{
		{Host: "www.example.com", Port: 443, Issue: "TLS 1.0 enabled", Severity: "medium"},
		{Host: "api.example.com", Port: 8443, Issue: "Known vulnerable server", Severity: "9.8", CVE: "cve-2024-12345"},
		{Host: "mail.example.net"},
		{Host: "outside.example.org"}, // outside the scope: the adapter leaves it out
	}}, conformance.Options{})
}
