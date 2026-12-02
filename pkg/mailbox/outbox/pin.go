// Package outbox is the HTTPS outbox of a sync-feed mailbox: for an edge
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

// SelfSigned makes a TLS certificate for key. It carries no host name: the
// peer checks the pin, never the name.
func SelfSigned(key ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "openctem-outbox"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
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

// peerKey returns the Ed25519 key of the first certificate the peer sent
// when its pin is in pins.
func peerKey(raw [][]byte, pins map[string]bool) (ed25519.PublicKey, error) {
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
