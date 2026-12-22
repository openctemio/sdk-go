// Package testdisk lets a test binary say how full the volume of the local
// store is, so its result does not depend on the machine it runs on. Nothing
// but tests sets it (TestTestdiskIsSetOnlyByTests).
package testdisk

import "sync/atomic"

// Space is a volume's free and total size in bytes.
type Space struct{ Free, Total uint64 }

var fake atomic.Pointer[Space]

// Set makes every volume look like s until the returned function restores
// what was there before.
func Set(s Space) (restore func()) {
	old := fake.Swap(&s)
	return func() { fake.Store(old) }
}

// Get is the size a test set; ok is false outside tests.
func Get() (s Space, ok bool) {
	if p := fake.Load(); p != nil {
		return *p, true
	}
	return Space{}, false
}
