//go:build !unix

package core

import (
	"errors"
	"io/fs"
)

// checkHostOwned: without Unix owners the file cannot prove who made it; use
// SENSOR_ALLOW_PRIVATE_TARGETS=1.
func checkHostOwned(string, fs.FileInfo, uint32) error {
	return errors.New("this system has no file owner to check; set " + EnvSensorAllowPrivateTargets + "=1 instead")
}
