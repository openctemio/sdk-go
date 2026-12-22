//go:build unix

package core

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
)

// checkHostOwned: owner owns it and nobody else can write to it.
func checkHostOwned(what string, fi fs.FileInfo, owner uint32) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("its owner cannot be read")
	}
	if st.Uid != owner {
		return fmt.Errorf("%s belongs to user %d, not root", what, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be written by others (mode %04o)", what, fi.Mode().Perm())
	}
	return nil
}
