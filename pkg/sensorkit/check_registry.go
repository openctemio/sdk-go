package sensorkit

import "encoding/json"

// CheckSpec is one config check id the SDK can put in a sensor's setup
// report, with every code it reports it under. Ids are wire contract: the
// platform explains a check from its own catalog keyed by (id, code), and
// shows "the platform does not know this check yet" for one it lacks.
type CheckSpec struct {
	// ID is the check id. A "*" segment stands for a name the sensor
	// fills in (tool.*.binary reports tool.semgrep.binary).
	ID    string   `json:"id"`
	Codes []string `json:"codes"`
	// Local marks a check only the doctor command prints on the host;
	// it never reaches the platform, which needs no catalog entry.
	Local bool `json:"local,omitempty"`
}

// CheckRegistry lists every check id the SDK reports. A new check is
// registered here in the same change that adds it: TestCheckRegistry*
// fails when a Check* constant or a literal code is missing, and the
// golden file testdata/check-registry.json (refreshed with
// `go test ./pkg/sensorkit -run TestCheckRegistryGolden -update`) is what
// the platform's contract test reads. Add the id and its codes to the
// platform catalog (server/internal/app/sensor/config_check_catalog.go in
// openctemio/openctem) too. Never rename an id or a code: add a new one.
func CheckRegistry() []CheckSpec {
	return []CheckSpec{
		{ID: "tool.*.binary", Codes: []string{"ok", "not_installed", "broken", "check_error"}},
		{ID: "tool.*.selection", Codes: []string{"not_selected", "policy_excluded"}},
		{ID: "tool.*.registration", Codes: []string{"register_failed"}},
		{ID: "tools.adapter.*", Codes: []string{"adapter_refused"}},
		{ID: CheckToolsAvailable, Codes: []string{"ok", "none"}},
		{ID: CheckStatePersistent, Codes: []string{"persistent", "not_persistent", "unknown"}},
		{ID: CheckKeyRenewal, Codes: []string{"enabled", "disabled", "off_not_persistent", "start_failed"}},
		{ID: CheckOutboxPersistent, Codes: []string{"persistent", "not_persistent", "unknown"}},
		{ID: CheckScanProxyInherit, Codes: []string{"direct", "inherit_explicit", "inherits_proxy"}},
		{ID: CheckCAPinHost, Codes: []string{"ip_url_with_pin"}},
		{ID: CheckOOMProtect, Codes: []string{"protected", "not_requested", "unsupported", "no_permission", "failed"}},
		{ID: CheckSandboxNetwork, Codes: []string{"confined", "userns_disabled_host", "userns_blocked", "userns_restricted", "off", "sandbox_off", "unavailable"}},
		{ID: CheckSandboxUnconfined, Codes: []string{"sandboxed", "active_refused", "acknowledged", "settings_invalid", "probe_failed", "required_unmet"}},
		{ID: CheckAliasDeprecated, Codes: []string{"legacy_name"}},
		{ID: CheckEnvUnknown, Codes: []string{"unknown"}},
		{ID: CheckPlatformTLS, Codes: []string{"ok", "ca_file_unreadable", "ca_dir_unreadable"}},
		{ID: CheckLocalPolicy, Codes: []string{"enforced", "absent", "required_absent"}},
		{ID: CheckTemplateKeys, Codes: []string{"ok", "not_needed", "missing"}},
		{ID: CheckCommandPoller, Codes: []string{"running", "stopped"}},
		{ID: CheckTaskRootMemory, Codes: []string{"in_memory", "on_disk"}},
		{ID: CheckControlDNS, Codes: []string{"resolving", "address_literal", "via_proxy", "plain_http", "cached_address", "lookup_failed", "recovered"}},
		{ID: CheckCoreAddresses, Codes: []string{"listed", "not_reported", "none_known"}},
		{ID: CheckIsolation, Codes: []string{"strong", "process_only", "none_proven"}},
		{ID: CheckNetworkEgress, Codes: []string{"direct", "proxy", "none", "auto", "unknown", "unsupported"}},
		{ID: CheckNetworkDNSView, Codes: []string{"consistent", "split_view", "no_resolvers", "resolv_conf_unreadable", "unknown"}},
		{ID: CheckNetworkDeclared, Codes: []string{"routed", "unrouted", "nothing_declared", "routes_unknown"}},
		{ID: CheckDNSSearch, Codes: []string{"search_domains"}},
		{ID: CheckStoreDir, Codes: []string{"private", "not_private"}},
		{ID: CheckStoreKey, Codes: []string{"separate_key_file", "on_data_volume", "permissive"}},
		{ID: CheckStoreDisk, Codes: []string{"ok", "low", "critical", "unknown"}},
		{ID: CheckStoreKept, Codes: []string{"persistent", "not_persistent", "unknown"}},

		// Printed by `doctor` on the host only.
		{ID: CheckDoctorVersion, Codes: []string{"version"}, Local: true},
		{ID: CheckCgroupEnvelope, Codes: []string{"off", "delegated", "not_delegated"}, Local: true},
		{ID: CheckDiskFree, Codes: []string{"unknown", "low", "ok"}, Local: true},
		{ID: CheckStateDir, Codes: []string{"missing", "unreadable", "not_a_directory", "not_writable", "ok"}, Local: true},
		{ID: CheckPlatformDNS, Codes: []string{"not_set", "url_invalid", "ip_literal", "unresolved", "resolved"}, Local: true},
		{ID: CheckPlatformReach, Codes: []string{"url_invalid", "reachable", "plain_http"}, Local: true},
		{ID: CheckPlatformClock, Codes: []string{"no_date", "skewed", "drifting", "ok"}, Local: true},
		{ID: CheckKillSwitchPath, Codes: []string{"not_set", "engaged", "dir_missing", "ready"}, Local: true},
		{ID: CheckLocalPolicyLoad, Codes: []string{"invalid", "ok", "warnings"}, Local: true},
	}
}

// CheckRegistryJSON is the registry as the platform's contract file holds
// it (testdata/check-registry.json).
func CheckRegistryJSON() ([]byte, error) {
	return json.MarshalIndent(map[string]any{"checks": CheckRegistry()}, "", "  ")
}
