package tlsprobe

import (
	"net"
	"testing"
	"time"
)

// A proxy that ends the connection without an answer (the task's forwarder
// does so for a target it gave up) says nothing about the target: it is not
// the target's reset.
func TestAResetByTheProxyIsNotTheTargets(t *testing.T) {
	for name, reset := range map[string]bool{"reset": true, "closed": false} {
		for _, scheme := range []string{"http", "socks5h"} {
			t.Run(scheme+" "+name, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				go func() {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					buf := make([]byte, 1024)
					_, _ = c.Read(buf)
					if scheme == "socks5h" {
						_, _ = c.Write([]byte{5, 0}) // no authentication
						_, _ = c.Read(buf)
					}
					if reset {
						_ = c.(*net.TCPConn).SetLinger(0)
					}
					_ = c.Close()
				}()
				dial, err := Dialer(scheme + "://" + ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				r := Probe(t.Context(), dial, "192.0.2.1", 80, Options{Plain: true, HTTP: true, Timeout: 5 * time.Second})
				if r.Outcome != OutcomeUnknown || r.Err == "" {
					t.Errorf("outcome %q (%s), want unknown", r.Outcome, r.Err)
				}
			})
		}
	}
}
