package sensorkit

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/openctemio/sdk-go/pkg/reqlog"
)

// Settings of the request log (package reqlog).
const (
	EnvRequestLog      = "SENSOR_REQUEST_LOG"        // on (default) or off
	EnvRequestLogMaxMB = "SENSOR_REQUEST_LOG_MAX_MB" // default 1024
)

const requestLogPurpose = "request-log"

// openRequestLog opens the request log beside the local store. Logs of an
// earlier run stay readable and expire even when it is off now. A problem
// with it is a warning: a sensor scans without one.
func (k *Kit) openRequestLog() {
	ls := k.ls
	off := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvRequestLog))) {
	case "off", "false":
		off = true
	}
	maxMB := int64(0)
	if v := strings.TrimSpace(os.Getenv(EnvRequestLogMaxMB)); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 16 || n > 64<<10 {
			_, _ = fmt.Fprintf(k.errw, "Warning: %s=%q: want a number of MiB between 16 and %d; using the default\n", EnvRequestLogMaxMB, v, 64<<10)
		} else {
			maxMB = n
		}
	}
	st, err := reqlog.Open(reqlog.Options{
		Dir:      filepath.Join(filepath.Dir(ls.dir), "requests"),
		Sealer:   func(tenant string) (reqlog.Sealer, error) { return ls.store.Sealer(tenant, requestLogPurpose) },
		Policy:   func(string) reqlog.Policy { return reqlog.Policy{Off: off, MaxBytes: maxMB << 20} },
		MaxBytes: maxMB << 20,
		DiskLow:  func() bool { ok, _ := ls.store.AcceptsWork(); return !ok },
	})
	if err != nil {
		_, _ = fmt.Fprintf(k.errw, "Warning: no request log is kept: %v\n", err)
		return
	}
	ls.requests = st
}
