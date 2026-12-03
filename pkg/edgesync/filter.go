package edgesync

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
)

// reportable are the asset types an edge reports: what can be seen of an
// organization from the internet. Anything else is dropped.
var reportable = map[ctis.AssetType]bool{
	ctis.AssetTypeDomainName:  true,
	ctis.AssetTypeIPAddress:   true,
	ctis.AssetTypeService:     true,
	ctis.AssetTypeWebOrigin:   true,
	ctis.AssetTypeCertificate: true,
}

// Dropped counts what the scope filter removed, by reason.
type Dropped struct {
	OutOfScope int `json:"out_of_scope"`
	Internal   int `json:"internal"`
	Type       int `json:"type"`
	Orphan     int `json:"orphan"`
}

// Add sums two counts.
func (d *Dropped) Add(o Dropped) {
	d.OutOfScope += o.OutOfScope
	d.Internal += o.Internal
	d.Type += o.Type
	d.Orphan += o.Orphan
}

// Total is the number of dropped records.
func (d Dropped) Total() int { return d.OutOfScope + d.Internal + d.Type + d.Orphan }

type verdict int

const (
	keep verdict = iota
	dropScope
	dropInternal
	dropType
)

// FilterReport returns a copy of r with only what the scope allows: assets
// of an external type whose host is under a scope root (names) or public and
// not excluded (addresses), findings and relationships whose assets were
// kept. Dependencies and endpoints are removed (not external
// observations). It is the one rule every adapter's output passes through.
func FilterReport(s *syncfeed.Scope, r *ctis.Report) (*ctis.Report, Dropped) {
	var d Dropped
	out := *r
	out.Assets = nil
	out.Findings = nil
	out.Relationships = nil
	out.Dependencies = nil
	out.Endpoints = nil
	kept := map[string]bool{}
	for _, a := range r.Assets {
		switch judgeAsset(s, a) {
		case keep:
			out.Assets = append(out.Assets, a)
			if a.ID != "" {
				kept[a.ID] = true
			}
		case dropScope:
			d.OutOfScope++
		case dropInternal:
			d.Internal++
		case dropType:
			d.Type++
		}
	}
	for _, f := range r.Findings {
		if kept[f.AssetRef] {
			out.Findings = append(out.Findings, f)
		} else {
			d.Orphan++
		}
	}
	for _, rel := range r.Relationships {
		if kept[rel.FromRef] && kept[rel.ToRef] {
			out.Relationships = append(out.Relationships, rel)
		} else {
			d.Orphan++
		}
	}
	d.Orphan += len(r.Dependencies) + len(r.Endpoints)
	return &out, d
}

func judgeAsset(s *syncfeed.Scope, a ctis.Asset) verdict {
	if !reportable[a.Type] {
		return dropType
	}
	switch a.Type {
	case ctis.AssetTypeCertificate:
		return keep
	case ctis.AssetTypeDomainName:
		return judgeHost(s, a.Value)
	case ctis.AssetTypeIPAddress:
		return judgeHost(s, a.Value)
	case ctis.AssetTypeService:
		host, ok := serviceHost(a.Value)
		if !ok {
			return dropScope
		}
		return judgeHost(s, host)
	case ctis.AssetTypeWebOrigin:
		u, err := url.Parse(a.Value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return dropScope
		}
		return judgeHost(s, u.Hostname())
	}
	return dropType
}

// serviceHost reads the host of "host:port/transport" or "host:port".
func serviceHost(v string) (string, bool) {
	hp, _, _ := strings.Cut(v, "/")
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return "", false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", false
	}
	return host, true
}

// judgeHost keeps a name under a scope root and not excluded, and a public
// address that is not excluded (an in-scope name may resolve outside the
// listed ranges; the platform decides what it is). Internal addresses and
// internal names are never kept.
func judgeHost(s *syncfeed.Scope, host string) verdict {
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		if addrscope.IsInternal(ip) {
			return dropInternal
		}
		for _, e := range s.Exclusions {
			if p, err := netip.ParsePrefix(e); err == nil && p.Contains(ip.Unmap()) {
				return dropScope
			}
		}
		return keep
	}
	if !s.InScope(host) {
		if isInternalName(host) {
			return dropInternal
		}
		return dropScope
	}
	return keep
}

func isInternalName(h string) bool {
	_, dropped, _ := syncfeed.BuildScope(syncfeed.ScopeInput{Roots: []string{h}}, timeZero)
	for _, d := range dropped {
		if d.Reason == syncfeed.DropInternalName {
			return true
		}
	}
	return false
}
