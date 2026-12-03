// Package outbox is the relay's client of the HTTPS outbox of a sync-feed
// mailbox, and the pinning rules both ends share; the server is package
// outboxserver, so a sensor that links this package links no listener.
//
// The HTTPS outbox of a sync-feed mailbox: for an edge
// host without object storage. It is a separate minimal server (its own
// container) that serves objects the edge already signed and sealed from a
// read-only outbox folder, and takes the platform's sealed scope documents
// and pairing offers into a write-only inbox folder. It holds no signing or
// decryption key of the link: only its TLS server key.
//
// Who may connect: only a relay whose client key was pinned at pairing.
// TLS 1.3 with a required client certificate whose public key (Ed25519)
// matches a pin; anything else fails during the handshake, before any HTTP
// is parsed. On top, every request carries an RFC 9421 signature by the same
// key (pkg/sensorsig), with a nonce the server remembers for the signature
// window, so a captured request cannot be replayed.
//
// The server certificate is self-signed and pinned by the relay: no public
// certificate authority, no port 80, no certificate transparency entry
// that names the host.
//
// Deployment: bound to the WireGuard interface by default (the host
// exposes only the WireGuard UDP port); public mode (443 with an IP
// allow-list at the firewall) is the operator's explicit choice.
//
// Stability: Experimental (docs/STABILITY.md).
package outbox

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"
)

// Pin is the "sha256:<hex>" of a public key's SubjectPublicKeyInfo.
func Pin(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ParsePin checks a pin's form and returns it lower-cased.
func ParsePin(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	h, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(h) != 64 {
		return "", errors.New("outbox: a pin is sha256:<64 hex>")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", errors.New("outbox: a pin is sha256:<64 hex>")
	}
	return s, nil
}

// ServerName is the one name in an outbox certificate. It names no host:
// the relay verifies the certificate it pinned, under this fixed name.
const ServerName = "openctem-outbox"

// SelfSigned makes the self-signed TLS certificate of key. The same key
// always gives the same certificate (fixed serial from the key, fixed
// validity, deterministic Ed25519 signature), so the certificate the relay
// pinned at pairing survives restarts.
func SelfSigned(key ed25519.PrivateKey) (tls.Certificate, error) {
	sum := sha256.Sum256(key.Public().(ed25519.PublicKey))
	serial := new(big.Int).SetBytes(sum[:15])
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: ServerName},
		DNSNames:              []string{ServerName},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// PathPrefix is the URL path of objects: PathPrefix + name.
const PathPrefix = "/v1/o/"

// PeerKey returns the Ed25519 key of the first certificate the peer sent
// when its pin is in pins (the server's check of a relay).
func PeerKey(raw [][]byte, pins map[string]bool) (ed25519.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errNoCert
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, errNoCert
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errNotPinned
	}
	p, err := Pin(pub)
	if err != nil || !pins[p] {
		return nil, errNotPinned
	}
	return pub, nil
}

var (
	errNoCert    = errors.New("outbox: peer sent no certificate")
	errNotPinned = errors.New("outbox: peer key is not pinned")
)

// CertificateText is the base64 form of a certificate's DER bytes: what the
// edge's install prints and the relay's configuration takes.
func CertificateText(c tls.Certificate) string {
	return base64.StdEncoding.EncodeToString(c.Certificate[0])
}

// parseCertificateText reads CertificateText.
func parseCertificateText(s string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("outbox: server certificate is not base64")
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("outbox: server certificate does not parse")
	}
	if _, ok := c.PublicKey.(ed25519.PublicKey); !ok {
		return nil, errors.New("outbox: server certificate key is not Ed25519")
	}
	return c, nil
}
