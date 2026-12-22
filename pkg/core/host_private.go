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

// Where the consent file is, who must own it, and where the kernel lists
// this process's mounts and its first process (tests use their own).
var (
	hostPrivatePath  = HostPrivateFile
	hostPrivateOwner = uint32(0)
	hostMountInfo    = "/proc/self/mountinfo"
	hostInitComm     = "/proc/1/comm"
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

// hostPrivateFileSeen reports whether a consent file the host's owner makes
// reaches this sensor: its directory is the host's (mounted into the
// container, or the sensor runs on the host itself) and only root can write
// to it. An image's own /etc/openctem, or one a runtime made to hold another
// mount, is not the host's. Unsure is false.
func hostPrivateFileSeen() bool {
	dir := filepath.Dir(hostPrivatePath)
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || checkHostOwned("its directory", fi, hostPrivateOwner) != nil {
		return false
	}
	if mounts, err := os.ReadFile(hostMountInfo); err == nil {
		for line := range strings.Lines(string(mounts)) {
			// "36 35 98:0 /root /mount/point options …": the fifth field.
			if f := strings.Fields(line); len(f) > 4 && f[4] == dir {
				return true
			}
		}
	}
	first, err := os.ReadFile(hostInitComm)
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(first)) {
	case "systemd", "init":
		return true
	}
	return false
}

// LiveScanTargetPolicy is DefaultScanTargetPolicy with the host's
// private-range switch read at every check (ScanTargetPolicy.PrivateNow).
func LiveScanTargetPolicy() *ScanTargetPolicy {
	p := DefaultScanTargetPolicy()
	p.PrivateNow = func() bool { return HostPrivateTargets().Allowed }
	return p
}
