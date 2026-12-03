package sensorkit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/s3box"
)

// EnvEdgeMailboxes names the host file that configures the edge relay's
// mailboxes (JSON, mode 0600). Credentials are read from the files it
// names, never from the platform.
const EnvEdgeMailboxes = "SENSOR_EDGE_MAILBOXES"

// EdgeMailboxFile is the file's shape.
type EdgeMailboxFile struct {
	Mailboxes map[string]EdgeMailboxConfig `json:"mailboxes"`
}

// EdgeMailboxConfig is one mailbox.
type EdgeMailboxConfig struct {
	// Type is "s3", "outbox" or "dir".
	Type string `json:"type"`
	// s3
	Endpoint             string `json:"endpoint,omitempty"`
	Region               string `json:"region,omitempty"`
	Bucket               string `json:"bucket,omitempty"`
	Prefix               string `json:"prefix,omitempty"`
	PathStyle            bool   `json:"path_style,omitempty"`
	AccessKeyFile        string `json:"access_key_file,omitempty"`
	SecretKeyFile        string `json:"secret_key_file,omitempty"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint,omitempty"`
	// outbox
	URL        string `json:"url,omitempty"`
	KeyFile    string `json:"key_file,omitempty"`
	ServerCert string `json:"server_cert,omitempty"`
	// dir
	Path string `json:"path,omitempty"`
}

// LoadEdgeMailboxes reads the mailbox file for side (the relay is
// syncfeed.WriterPlatform, an edge syncfeed.WriterEdge). The file and every
// secret file must not be readable by others.
func LoadEdgeMailboxes(path string, side syncfeed.Writer) (map[string]mailbox.Mailbox, error) {
	raw, err := readPrivate(path)
	if err != nil {
		return nil, err
	}
	var f EdgeMailboxFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", EnvEdgeMailboxes, err)
	}
	out := map[string]mailbox.Mailbox{}
	for name, c := range f.Mailboxes {
		if !mailboxNameRe.MatchString(name) {
			return nil, fmt.Errorf("%s: mailbox name %q (lower-case letters, digits, - and _)", EnvEdgeMailboxes, name)
		}
		mb, err := openMailbox(c, side)
		if err != nil {
			return nil, fmt.Errorf("%s: mailbox %s: %w", EnvEdgeMailboxes, name, err)
		}
		out[name] = mb
	}
	return out, nil
}

func openMailbox(c EdgeMailboxConfig, side syncfeed.Writer) (mailbox.Mailbox, error) {
	switch c.Type {
	case "s3":
		ak, err := readPrivate(c.AccessKeyFile)
		if err != nil {
			return nil, err
		}
		sk, err := readPrivate(c.SecretKeyFile)
		if err != nil {
			return nil, err
		}
		return s3box.New(s3box.Config{Endpoint: c.Endpoint, Region: c.Region, Bucket: c.Bucket, Prefix: c.Prefix, PathStyle: c.PathStyle,
			AccessKeyID: strings.TrimSpace(string(ak)), SecretAccessKey: strings.TrimSpace(string(sk)), Side: side, AllowPrivateEndpoint: c.AllowPrivateEndpoint})
	case "outbox":
		if side != syncfeed.WriterPlatform {
			return nil, errors.New("an edge writes its outbox folder directly; only the relay reaches an outbox over HTTPS")
		}
		key, err := LoadOutboxClientKey(c.KeyFile)
		if err != nil {
			return nil, err
		}
		return outbox.NewClient(outbox.ClientConfig{URL: c.URL, Key: key, ServerCert: c.ServerCert})
	case "dir":
		if c.Path == "" {
			return nil, errors.New("dir mailbox needs a path")
		}
		return mailbox.OpenDir(c.Path, side)
	}
	return nil, fmt.Errorf("unknown mailbox type %q", c.Type)
}

// LoadOutboxClientKey reads the relay's outbox key: a 32-byte Ed25519 seed
// in a file only its owner can read.
func LoadOutboxClientKey(path string) (ed25519.PrivateKey, error) {
	seed, err := readPrivate(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("outbox key file must hold a 32-byte seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func readPrivate(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path missing")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by others (chmod 600)", path)
	}
	return os.ReadFile(path)
}
