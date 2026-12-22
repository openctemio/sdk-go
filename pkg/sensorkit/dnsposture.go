package sensorkit

import "github.com/openctemio/sdk-go/pkg/lookupjob"

// Environment of the DNS posture lookups.
const (
	EnvDNSPosture  = "SENSOR_DNS_POSTURE"
	EnvDNSResolver = "SENSOR_DNS_RESOLVER"
)

// ServeDNSPosture makes the kit answer DNS posture lookup jobs.
func (k *Kit) ServeDNSPosture() (bool, error) { return false, nil }

func (k *Kit) lookupServices() map[string]lookupjob.Service { return nil }
