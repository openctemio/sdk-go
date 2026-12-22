package core

// Whether this host lets the sensor scan private networks (RFC 1918, IPv6
// ULA). Only the host's owner decides, in one of two ways:
//
//   - SENSOR_ALLOW_PRIVATE_TARGETS=1 in the sensor's environment;
//   - the file HostPrivateFile, made by root (`sudo touch
//     /etc/openctem/allow-private`). The sensor mounts that directory
//     read-only, so neither the sensor nor the platform can make it.
//
// The file is read at every check, so it opens and closes private targets
// without a restart. An environment value other than "" or 1 refuses them
// whatever the file says. A local policy can still refuse private targets,
// and loopback, link-local and metadata addresses stay refused.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// HostPrivateFile is the file the host's owner creates to let the sensor
// scan private networks. It counts only when it is a regular file, root
// owns it and its directory, and nobody else can write to either.
const HostPrivateFile = "/etc/openctem/allow-private"

// Where the consent file is and who must own it (tests use their own
// directory and user).
var (
	hostPrivatePath  = HostPrivateFile
	hostPrivateOwner = uint32(0)
)

// Values of HostPrivate.Source and LocalPolicyReport.AllowPrivateSource.
const (
	HostPrivateByEnv  = "env"
	HostPrivateByFile = "file"
)

// HostPrivate is the host's answer about private targets now.
type HostPrivate struct {
	Allowed bool
	// Source says what allowed it (HostPrivateByEnv or HostPrivateByFile);
	// "" while refused.
	Source string
	// Problem says why a consent file that exists does not count; "" when
	// there is nothing to say.
	Problem string
}

// HostPrivateTargets reads the host's private-range switch now.
func HostPrivateTargets() HostPrivate { return hostPrivate(os.LookupEnv) }

func hostPrivate(lookup func(string) (string, bool)) HostPrivate {
	v, _ := lookup(EnvSensorAllowPrivateTargets)
	switch strings.TrimSpace(v) {
	case "1":
		return HostPrivate{Allowed: true, Source: HostPrivateByEnv}
	case "":
	default:
		return HostPrivate{}
	}
	if err := checkHostFile(hostPrivatePath, hostPrivateOwner); errors.Is(err, fs.ErrNotExist) {
		return HostPrivate{}
	} else if err != nil {
		return HostPrivate{Problem: fmt.Sprintf("%s is ignored and private targets stay refused: %v", hostPrivatePath, err)}
	}
	return HostPrivate{Allowed: true, Source: HostPrivateByFile}
}

// checkHostFile reports why path is not a file only its owner can have put
// there (fs.ErrNotExist: there is none).
func checkHostFile(path string, owner uint32) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("it is not a regular file")
	}
	if err := checkHostOwned("the file", fi, owner); err != nil {
		return err
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !dir.IsDir() {
		return errors.New("its directory is a link")
	}
	return checkHostOwned("its directory", dir, owner)
}

// LiveScanTargetPolicy is DefaultScanTargetPolicy with the host's
// private-range switch read at every check (ScanTargetPolicy.PrivateNow).
func LiveScanTargetPolicy() *ScanTargetPolicy {
	p := DefaultScanTargetPolicy()
	p.PrivateNow = func() bool { return HostPrivateTargets().Allowed }
	return p
}
