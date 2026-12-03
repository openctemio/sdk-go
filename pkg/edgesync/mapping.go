package edgesync

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	ctis "github.com/openctemio/ctis/v2"
)

// Mapping helpers for adapters. Every source builds its assets with them, so
// the same host from two sources (or from an internal scan) gets the same
// canonical value and the same reference, and the platform merges them
// into one asset and one finding.

// DomainAsset is a domain name asset with its canonical value and key.
func DomainAsset(name string) (ctis.Asset, error) {
	v, err := ctis.CanonicalDomain(name)
	if err != nil {
		return ctis.Asset{}, err
	}
	return asset(ctis.AssetTypeDomainName, v), nil
}

// AddressAsset is an IP address asset.
func AddressAsset(addr string) (ctis.Asset, error) {
	v, err := ctis.CanonicalIP(addr)
	if err != nil {
		return ctis.Asset{}, err
	}
	return asset(ctis.AssetTypeIPAddress, v), nil
}

// ServiceAsset is a service asset ("host:port/transport").
func ServiceAsset(host string, port int, transport string) (ctis.Asset, error) {
	v, err := ctis.CanonicalService(host, port, transport)
	if err != nil {
		return ctis.Asset{}, err
	}
	return asset(ctis.AssetTypeService, v), nil
}

// OriginAsset is a web origin asset (scheme://host[:port]).
func OriginAsset(origin string) (ctis.Asset, error) {
	v, err := ctis.CanonicalOrigin(origin)
	if err != nil {
		return ctis.Asset{}, err
	}
	return asset(ctis.AssetTypeWebOrigin, v), nil
}

// CertificateAsset is a certificate asset by the SHA-256 of its DER bytes
// (hex, separators and case ignored).
func CertificateAsset(sha256Hex string) (ctis.Asset, error) {
	h := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(sha256Hex))
	if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
		return ctis.Asset{}, errors.New("edgesync: certificate fingerprint must be a SHA-256")
	}
	return asset(ctis.AssetTypeCertificate, h), nil
}

func asset(t ctis.AssetType, v string) ctis.Asset {
	return ctis.Asset{ID: AssetRef(t, v), Type: t, Value: v}
}

// AssetRef is the document-local id the mapping helpers give an asset:
// derived from the CTIS asset key of its canonical value, so it is stable
// across pulls and sources, and not UUID-shaped (CTIS keeps UUIDs out of
// document-local references).
func AssetRef(t ctis.AssetType, canonicalValue string) string {
	return "a-" + strings.ReplaceAll(ctis.AssetKey(t, canonicalValue), "-", "")[:24]
}

// Severity maps a vendor's severity word or a CVSS base score to CTIS.
// Anything it does not know is "unknown", never a guess.
func Severity(s string) ctis.Severity {
	w := strings.ToLower(strings.TrimSpace(s))
	switch w {
	case "critical", "urgent", "p1":
		return ctis.SeverityCritical
	case "high", "important", "severe", "p2":
		return ctis.SeverityHigh
	case "medium", "moderate", "p3":
		return ctis.SeverityMedium
	case "low", "minor", "p4":
		return ctis.SeverityLow
	case "info", "informational", "information", "none", "p5":
		return ctis.SeverityInfo
	}
	if f, err := strconv.ParseFloat(w, 64); err == nil && f >= 0 && f <= 10 {
		switch {
		case f >= 9:
			return ctis.SeverityCritical
		case f >= 7:
			return ctis.SeverityHigh
		case f >= 4:
			return ctis.SeverityMedium
		case f > 0:
			return ctis.SeverityLow
		}
		return ctis.SeverityInfo
	}
	return ctis.SeverityUnknown
}

// CVE returns the canonical CVE id ("CVE-2024-12345") or "".
func CVE(s string) string {
	u := strings.ToUpper(strings.TrimSpace(s))
	rest, ok := strings.CutPrefix(u, "CVE-")
	if !ok {
		return ""
	}
	year, num, ok := strings.Cut(rest, "-")
	if !ok || len(year) != 4 || len(num) < 4 || len(num) > 7 || !digits(year) || !digits(num) {
		return ""
	}
	return u
}

// CWE returns the canonical CWE id ("CWE-79") or "".
func CWE(s string) string {
	u := strings.ToUpper(strings.TrimSpace(s))
	n, ok := strings.CutPrefix(u, "CWE-")
	if !ok || n == "" || len(n) > 6 || !digits(n) {
		return ""
	}
	return u
}

func digits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
