package toolhost

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
)

// More job slots must not mean more requests to one server: jobs of one
// sensor that scan different names of one address share that address's one
// rate.
func TestJobsOnOneAddressShareOneRate(t *testing.T) {
	const (
		jobs    = 5
		rps     = 20
		address = "192.0.2.10"
		window  = 2 * time.Second
	)
	rates := adapt.NewSensorRate()
	ctx, cancel := context.WithTimeout(context.Background(), window)
	defer cancel()
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := range jobs {
		job := adapt.NewHostRate(rps)
		job.Share(rates, "org")
		name := fmt.Sprintf("host%d.example.com", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if job.Acquire(ctx, name) != nil || job.AcquireAddr(ctx, address) != nil {
					return
				}
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	// One budget: the rate for the window, and the first token.
	if got, limit := admitted.Load(), int64(rps*window.Seconds())+2; got > limit {
		t.Fatalf("%d jobs sent %d requests to one address in %s, more than one budget (%d)", jobs, got, window, limit)
	}
}
