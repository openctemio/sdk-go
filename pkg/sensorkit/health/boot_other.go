//go:build !linux

package health

import "time"

// sinceBoot: not read on this system; the wall clock is used.
func sinceBoot() (string, time.Duration) { return "", 0 }
