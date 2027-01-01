package toolhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/openctemio/sdk-go/internal/toolrt"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/tool"
)

var placeholderRE = regexp.MustCompile(`\{\{\s*([^{}]*?)\s*\}\}`)

// Files the exec profile writes into the task directory.
const (
	targetsFile     = "targets.txt"
	targetsJSONFile = "targets.json"
	configFile      = "config.json"
	// webScopeFile is the job's web scope (webscope.Scope as JSON; "null"
	// without one): an exec-profile crawler reads it to keep to the scope.
	webScopeFile = "web_scope.json"
	outputFile   = "output"
)

// runExec runs a zero-code tool: the runtime writes the targets and the
// config into the task directory, expands run.argv (closed placeholders,
// no shell, every substituted value checked like a user's extra argument),
// runs the CLI in the sandbox and reads its CTIS or SARIF output through
// the same checks as any record. All targets share the outcome.
func (h *Host) runExec(ctx context.Context, m tool.Manifest, task tool.Task, o RunOptions, argv []string) (*Outcome, error) {
	start := time.Now()
	if task.IsRetest() {
		return h.failedOutcome(m, task, tool.AsError(tool.Invalid("an exec-profile tool cannot retest"))), nil
	}
	p, ierr, err := h.prepare(ctx, m, task, o)
	if err != nil {
		return nil, err
	}
	if ierr != nil {
		return h.failedOutcome(m, task, ierr), nil
	}
	// An exec-profile tool receives no credentials (manifest validation),
	// so there is nothing to forget beyond its directory.
	defer func() { _ = os.RemoveAll(p.workdir) }()
	if isMappedFormat(m.Run.Output.Format) {
		// Loaded before the tool starts: a missing, invalid or changed
		// mapping file refuses the task instead of wasting a scan.
		mp, err := tool.LoadMappingFile(o.Dir, m.Run.Output.Mapping, m.Run.Output.MappingDigest)
		if err != nil {
			return h.failedOutcome(m, task, &tool.Error{Class: tool.ToolError, Detail: tool.CapDetail(err.Error())}), nil
		}
		p.mapping = mp
	}
	if err := writeExecFiles(p); err != nil {
		return nil, err
	}
	argv, ierr = expandArgv(argv, p)
	if ierr != nil {
		return h.failedOutcome(m, task, ierr), nil
	}
	_, _, maxBytes, _ := m.Resources.Limits()
	timeout := p.timeout
	stdout := &cappedBuffer{max: int(min(maxBytes, 1<<30))}
	stderr := &cappedBuffer{max: MaxStderr}
	be := h.backend()
	eg, err := h.startEgress(ctx, be, p)
	if err != nil {
		return nil, err
	}
	defer eg.stop()
	// A CLI that connects to its targets runs under the task's per-host
	// budget like a tool that speaks the protocol: the forwarder holds it,
	// and the canary reads what the hosts answer on HTTPS (it ends with
	// the forwarder).
	eg.watch(h.startCanary(ctx, p, eg))
	t, err := be.Prepare(executor.TaskSpec{
		ID: m.Name, Argv: argv, Env: h.taskEnv(m, o.Env), SetEnv: h.taskSetEnv(o.Env), Dir: p.workdir,
		WritePaths: append([]string{p.workdir}, o.WritePaths...), ReadPaths: append(executor.ReadPathsFrom(ctx), p.contentPaths...), Limits: o.Limits,
		Network: networkClass(m.Permissions.Network), Stdout: stdout, Stderr: stderr,
		Hooks:       executor.ProcessHooks{Configure: core.ConfigureScannerProcess, Started: core.ApplyScannerPriority, Finished: core.ReapScannerProcess},
		EgressProxy: eg.proxyPath(), EgressDNS: eg.dnsPath(), Envelope: envelopeFor(m), Passive: !m.Tier.Exceeds(tool.T0),
	})
	if err != nil {
		return nil, fmt.Errorf("toolhost: %w", err)
	}
	defer func() { _ = t.Cleanup() }()
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := h.startAndWait(ctx, runCtx, m, t)
	if err != nil {
		return nil, err
	}

	oom, oomKind := execOOM(ctx, runCtx, res)
	recordUsage(ctx, res, oom != "")
	// Only the host's OOM kill is a transient start failure.
	out := &Outcome{Sandbox: be.Status(), ExitCode: -1, startKind: strings.TrimPrefix(oomKind, "oom_envelope"), Identity: p.applied}
	if res != nil {
		out.ExitCode, out.Sandbox = res.ExitCode, res.Sandbox
	}
	out.Stderr = p.redact(toolrt.CleanString(stderr.String()))
	var runErr *tool.Error
	partial := false
	switch {
	case ctx.Err() != nil:
		runErr = &tool.Error{Class: tool.Canceled, Detail: "canceled"}
	case runCtx.Err() != nil:
		runErr = &tool.Error{Class: tool.Timeout, Retryable: true, Detail: "task timeout"}
	case oom != "":
		runErr = &tool.Error{Class: tool.ToolCrashed, Retryable: true, Detail: oom, StartFailure: oomKind}
	case stdout.Overflowed():
		runErr = &tool.Error{Class: tool.ResourceExhausted, Retryable: true, Detail: "output larger than the limit"}
	default:
		switch outcome := exitOutcome(m.Run.ExitCodes, out.ExitCode); outcome {
		case "ok":
		case "partial":
			partial = true
		default:
			runErr = &tool.Error{Class: tool.ErrorClass(outcome), Retryable: tool.ErrorClass(outcome).Retryable(),
				Detail: fmt.Sprintf("exited with status %d", out.ExitCode)}
		}
	}
	if runErr == nil {
		data := stdout.Bytes()
		if m.Run.Output.From == "file" {
			data, err = readOutputFile(filepath.Join(p.workdir, outputFile), maxBytes)
			if err != nil {
				runErr = &tool.Error{Class: tool.OutputRejected, Detail: "output file: " + err.Error()}
			}
		}
		if runErr == nil {
			if err := ingestOutput(ctx, p, m.Run.Output.Format, data); err != nil {
				if errors.Is(err, tool.ErrOutputLimit) {
					partial = true
				} else {
					runErr = &tool.Error{Class: tool.OutputRejected, Detail: p.redact(tool.CapDetail(err.Error()))}
				}
			}
		}
	}
	for _, tg := range p.task.Targets {
		if runErr == nil {
			_ = p.asm.Target(tg.Ref, tool.StateDone, nil)
		} else {
			_ = p.asm.Target(tg.Ref, tool.StateFailed, runErr)
		}
	}
	out.Err = runErr
	out.Status = p.asm.Status(runErr)
	if runErr == nil && partial {
		out.Status = tool.StatusPartial
	}
	out.Report = p.asm.Report(time.Now().UTC())
	st := p.asm.Checker().Stats()
	out.Stats = Stats{Records: st.Records, Bytes: st.Bytes, Capped: st.Capped, Quarantined: st.Quarantined, Invalid: st.Invalid}
	for _, r := range p.asm.Results() {
		to := TargetOutcome{Ref: r.Target.Ref, Value: r.Target.Value, State: r.State}
		if r.Error != nil {
			to.Class, to.Detail = r.Error.Class, r.Error.Detail
		}
		out.Targets = append(out.Targets, to)
	}
	p.checkContract(out)
	p.addRefused(out)
	out.Logs = append(append(out.Logs, p.paceLines()...), p.notes...)
	lines := append(unconfinedBudget(p, eg, out), eg.finish(out, p.task.Targets)...)
	out.Logs = append(out.Logs, lines...)
	if h.LogSink != nil {
		for _, l := range lines {
			h.LogSink(ctx, m.Name, l)
		}
	}
	out.Duration = time.Since(start)
	h.stamp(out, m, p.task, "exec profile")
	return out, nil
}

func exitOutcome(codes map[string]string, code int) string {
	if v, ok := codes[strconv.Itoa(code)]; ok {
		return v
	}
	if code == 0 {
		return "ok"
	}
	return string(tool.ToolError)
}

func writeExecFiles(p *prepared) error {
	var lines []string
	for _, t := range p.task.Targets {
		lines = append(lines, t.Value)
	}
	txt := strings.Join(lines, "\n")
	if txt != "" {
		txt += "\n"
	}
	tj, err := json.Marshal(p.task.Targets)
	if err != nil {
		return err
	}
	ws, err := json.Marshal(p.task.WebScope)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{targetsFile: []byte(txt), targetsJSONFile: tj, configFile: p.task.Config, webScopeFile: ws} {
		if err := os.WriteFile(filepath.Join(p.workdir, name), data, 0o600); err != nil {
			return fmt.Errorf("toolhost: %w", err)
		}
	}
	return nil
}

// expandArgv substitutes the placeholders. A substituted value never
// starts with "-", contains no control character and passes the
// dangerous-flag check user extra arguments pass.
func expandArgv(argv []string, p *prepared) ([]string, *tool.Error) {
	var cfg map[string]any
	_ = json.Unmarshal(p.task.Config, &cfg)
	var target *tool.Target
	out := make([]string, 0, len(argv))
	var subErr *tool.Error
	for _, a := range argv {
		// A switch, or a list as the whole element, becomes its own
		// arguments; an element whose optional or list value is empty is
		// left out (the tool then uses its own default).
		if whole := wholePlaceholder(a); whole != "" {
			// The task's headers, the identification included: the flag
			// and "Name: value" for each, in name order.
			if flag, ok := tool.HeaderArgs(whole); ok {
				hs, ierr := headerArgs(flag, p.task.HTTP)
				if ierr != nil {
					return nil, ierr
				}
				out = append(out, hs...)
				continue
			}
			// The query parameter: the flag and "name=value", nothing when
			// the task has none.
			if flag, ok := tool.QueryArgs(whole); ok {
				if q := p.task.Identity; q != nil && q.Query != nil {
					out = append(out, flag, q.Query.Name+"="+q.Query.Value)
				}
				continue
			}
			// A content slot's packs, one argument each.
			if slot, ok := strings.CutSuffix(strings.TrimPrefix(whole, "content."), "..."); ok && strings.HasPrefix(whole, "content.") {
				out = append(out, p.task.ContentPaths(slot)...)
				continue
			}
			if key, form, flag, ok := tool.ConfigArg(whole); ok && (form == tool.ArgSwitch || form == tool.ArgList) {
				if form == tool.ArgSwitch {
					if b, _ := cfg[key].(bool); b {
						out = append(out, flag)
					}
					continue
				}
				items, ierr := listItems(cfg[key], whole)
				if ierr != nil {
					return nil, ierr
				}
				out = append(out, items...)
				continue
			}
		}
		if emptyOptional(a, cfg) || emptyContent(a, p.task) {
			continue
		}
		out = append(out, placeholderRE.ReplaceAllStringFunc(a, func(ph string) string {
			name := strings.TrimSpace(placeholderRE.FindStringSubmatch(ph)[1])
			var v string
			switch {
			case name == "task.targets_file":
				return filepath.Join(p.workdir, targetsFile)
			case name == "task.targets_json":
				return filepath.Join(p.workdir, targetsJSONFile)
			case name == "task.config_file":
				return filepath.Join(p.workdir, configFile)
			case name == "task.web_scope_file":
				return filepath.Join(p.workdir, webScopeFile)
			case name == "task.output":
				return filepath.Join(p.workdir, outputFile)
			case name == "task.workdir":
				return p.workdir
			case name == "http.user_agent":
				v = toolrt.EffectiveUserAgent(p.m, p.task)
			case strings.HasPrefix(name, "content."):
				return strings.Join(p.task.ContentPaths(strings.TrimSuffix(strings.TrimPrefix(name, "content."), "...")), ",")
			case strings.HasPrefix(name, "target."):
				if len(p.task.Targets) != 1 {
					subErr = tool.AsError(tool.Invalid("{{%s}} needs exactly one target per task; this task has %d", name, len(p.task.Targets)))
					return ""
				}
				target = &p.task.Targets[0]
				switch name {
				case "target.value":
					v = target.Value
				case "target.host":
					v = target.Host()
				case "target.port":
					if n := target.Port(); n > 0 {
						v = strconv.Itoa(n)
					}
				case "target.url":
					v = target.URL("")
				}
			case strings.HasPrefix(name, "config."):
				key, form, _, _ := tool.ConfigArg(name)
				if key == "" {
					key = strings.TrimPrefix(name, "config.")
				}
				val, ok := cfg[key]
				if !ok {
					return ""
				}
				if form == tool.ArgList {
					items, ierr := listItems(val, name)
					if ierr != nil {
						subErr = ierr
						return ""
					}
					return strings.Join(items, ",")
				}
				switch x := val.(type) {
				case string:
					v = x
				case bool:
					v = strconv.FormatBool(x)
				case float64:
					v = strconv.FormatFloat(x, 'f', -1, 64)
				default:
					subErr = tool.AsError(tool.Invalid("{{%s}} is not a scalar", name))
					return ""
				}
			default:
				subErr = tool.AsError(tool.Invalid("unknown placeholder {{%s}}", name))
				return ""
			}
			if err := checkValue(v); err != nil {
				subErr = tool.AsError(tool.Invalid("{{%s}}: %v", name, err))
				return ""
			}
			return v
		}))
	}
	if subErr != nil {
		return nil, subErr
	}
	return out, nil
}

// emptyContent reports whether an element names a content slot the task
// has no pack for (the element is left out; the tool uses its default).
func emptyContent(a string, task tool.Task) bool {
	for _, name := range tool.ArgvPlaceholders(a) {
		if slot, ok := strings.CutPrefix(name, "content."); ok && len(task.ContentPaths(strings.TrimSuffix(slot, "..."))) == 0 {
			return true
		}
	}
	return false
}

// wholePlaceholder is the placeholder name when the element is exactly one
// placeholder ("" otherwise).
func wholePlaceholder(a string) string {
	m := placeholderRE.FindStringSubmatchIndex(a)
	if m == nil || m[0] != 0 || m[1] != len(a) {
		return ""
	}
	return strings.TrimSpace(a[m[2]:m[3]])
}

// emptyOptional reports whether an element holds an optional or list
// placeholder whose value is not set, empty or false.
func emptyOptional(a string, cfg map[string]any) bool {
	for _, name := range tool.ArgvPlaceholders(a) {
		key, form, _, ok := tool.ConfigArg(name)
		if !ok || (form != tool.ArgOptional && form != tool.ArgList) {
			continue
		}
		switch v := cfg[key].(type) {
		case nil:
			return true
		case string:
			if v == "" {
				return true
			}
		case bool:
			if !v {
				return true
			}
		case []any:
			if len(v) == 0 {
				return true
			}
		}
	}
	return false
}

// listItems are the items of a list config value as arguments, each
// checked like any substituted value.
func listItems(val any, name string) ([]string, *tool.Error) {
	arr, ok := val.([]any)
	if val == nil {
		return nil, nil
	}
	if !ok {
		return nil, tool.AsError(tool.Invalid("{{%s}} is not a list", name))
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		var v string
		switch x := it.(type) {
		case string:
			v = x
		case float64:
			v = strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			v = strconv.FormatBool(x)
		default:
			return nil, tool.AsError(tool.Invalid("{{%s}}: items must be scalars", name))
		}
		if err := checkValue(v); err != nil {
			return nil, tool.AsError(tool.Invalid("{{%s}}: %v", name, err))
		}
		out = append(out, v)
	}
	return out, nil
}

func checkValue(v string) error {
	if strings.HasPrefix(v, "-") {
		return errors.New("a value cannot start with '-' (flag injection)")
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return errors.New("control characters")
	}
	return core.ValidateExtraArgs([]string{v})
}

func readOutputFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, errors.New("missing or not a plain file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ingestOutput feeds the CLI's output through the record checks.
func ingestOutput(ctx context.Context, p *prepared, format string, data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	switch format {
	case tool.OutputSARIF:
		opts := &core.ParseOptions{SecretKey: p.secretKey}
		if len(p.task.Targets) == 1 {
			opts.AssetValue = p.task.Targets[0].Value
			opts.AssetType = ctis.AssetType(p.task.Targets[0].Type)
		}
		r, err := (&core.SARIFParser{}).Parse(ctx, data, opts)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return ingestCTIS(p, raw)
	case tool.OutputCTIS:
		return ingestCTIS(p, data)
	case tool.OutputJSON, tool.OutputJSONL:
		return ingestMapped(ctx, p, data)
	case tool.OutputJSONLCTIS:
		for _, line := range bytes.Split(data, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var rec struct {
				Kind   string          `json:"kind"`
				Target string          `json:"target,omitempty"`
				Data   json.RawMessage `json:"data"`
			}
			d := json.NewDecoder(bytes.NewReader(line))
			d.DisallowUnknownFields()
			if err := d.Decode(&rec); err != nil {
				return fmt.Errorf("jsonl-ctis line: %w", err)
			}
			if err := ingestRecord(p, rec.Kind, rec.Target, rec.Data); err != nil {
				return err
			}
		}
		return nil
	}
	if isNamedFormat(format) {
		return ingestNamed(ctx, p, format, data)
	}
	return fmt.Errorf("unknown output format %q", format)
}

func ingestCTIS(p *prepared, data []byte) error {
	var r struct {
		Version      string            `json:"version"`
		Schema       string            `json:"$schema"`
		Metadata     json.RawMessage   `json:"metadata"`
		Tool         json.RawMessage   `json:"tool"`
		Assets       []json.RawMessage `json:"assets"`
		Findings     []json.RawMessage `json:"findings"`
		Dependencies []json.RawMessage `json:"dependencies"`
		Endpoints    []json.RawMessage `json:"endpoints"`
		// Relationships link assets of the report (CTIS 2.0: a host exposes
		// a service asset).
		Relationships []json.RawMessage `json:"relationships"`
		// Rules is the rule catalog findings name by rule_ref.
		Rules      []json.RawMessage `json:"rules"`
		Properties json.RawMessage   `json:"properties"`
		Extensions json.RawMessage   `json:"extensions"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return fmt.Errorf("CTIS report: %w", err)
	}
	if r.Version != "" && !ctis.IsCompatibleVersion(r.Version) {
		return fmt.Errorf("CTIS version %q is not supported", r.Version)
	}
	info := map[string]json.RawMessage{}
	if len(r.Tool) > 0 {
		info["tool"] = r.Tool
	}
	if len(r.Metadata) > 0 {
		var md map[string]json.RawMessage
		if err := json.Unmarshal(r.Metadata, &md); err == nil {
			// The document identity, time and per-target outcomes are the
			// runtime's own.
			for _, k := range []string{"id", "generated_at", "targets", "segment"} {
				delete(md, k)
			}
			if b, err := json.Marshal(md); err == nil {
				info["metadata"] = b
			}
		}
	}
	if len(r.Properties) > 0 {
		info["properties"] = r.Properties
	}
	if len(info) > 0 {
		b, _ := json.Marshal(info)
		ri, err := p.asm.Checker().InfoJSON(b)
		if err != nil {
			return err
		}
		p.asm.SetInfo(ri)
	}
	for _, rl := range r.Rules {
		if err := ingestRecord(p, tool.KindRule, "", rl); err != nil {
			return err
		}
	}
	for _, a := range r.Assets {
		if err := ingestRecord(p, tool.KindAsset, "", a); err != nil {
			return err
		}
	}
	for _, f := range r.Findings {
		// A finding of a CTIS document without an asset_ref is filed on the
		// task's target when there is exactly one.
		if err := ingestRecord(p, tool.KindFinding, p.asm.DefaultTargetRef(), f); err != nil {
			return err
		}
	}
	for _, dep := range r.Dependencies {
		if err := ingestRecord(p, tool.KindDependency, "", dep); err != nil {
			return err
		}
	}
	for _, e := range r.Endpoints {
		if err := ingestRecord(p, tool.KindEndpoint, "", e); err != nil {
			return err
		}
	}
	for _, rel := range r.Relationships {
		if err := ingestRecord(p, tool.KindRelationship, "", rel); err != nil {
			return err
		}
	}
	return nil
}

// ingestRecord checks one record. An undeclared or invalid record is
// skipped (counted); the output limit stops the ingest.
func ingestRecord(p *prepared, kind, ref string, data json.RawMessage) error {
	known, err := addRecord(p.asm, kind, ref, data)
	if !known {
		return fmt.Errorf("unknown record kind %q", kind)
	}
	if errors.Is(err, tool.ErrOutputLimit) {
		return err
	}
	return nil
}

// addRecord checks one record of a kind and adds it to the report (a
// finding without an asset is filed on target ref). known is false for a
// kind the protocol does not have.
func addRecord(asm *toolrt.Assembler, kind, ref string, data []byte) (known bool, err error) {
	chk := asm.Checker()
	switch kind {
	case tool.KindAsset:
		var a ctis.Asset
		if a, err = chk.AssetJSON(data); err == nil {
			asm.AddCheckedAsset(a)
		}
	case tool.KindFinding:
		var f ctis.Finding
		if f, err = chk.FindingJSON(data); err == nil {
			err = asm.AddCheckedFinding(ref, f)
		}
	case tool.KindDependency:
		var d ctis.Dependency
		if d, err = chk.DependencyJSON(data); err == nil {
			asm.AddCheckedDependency(d)
		}
	case tool.KindEndpoint:
		var e ctis.Endpoint
		if e, err = chk.EndpointJSON(data); err == nil {
			asm.AddCheckedEndpoint(e)
		}
	case tool.KindRule:
		var rl ctis.Rule
		if rl, err = chk.RuleJSON(data); err == nil {
			asm.AddCheckedRule(rl)
		}
	case tool.KindRelationship:
		var r ctis.Relationship
		if r, err = chk.RelationshipJSON(data); err == nil {
			asm.AddCheckedRelationship(r)
		}
	default:
		return false, nil
	}
	return true, err
}

// headerArgs is {{http.headers:-flag}}: the flag and "Name: value" for each
// header of the task's http settings, in name order. Each pair is one
// argument. A name that is not a token or a value with a control character
// (CR, LF, NUL, ...) refuses the task: it could add headers or requests in a
// tool that writes the line into a raw request. The settings were checked
// when they were built; this holds whatever built them.
func headerArgs(flag string, h *tool.HTTPSpec) ([]string, *tool.Error) {
	if h == nil || len(h.Headers) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(h.Headers))
	for k := range h.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]string, 0, 2*len(names))
	for _, k := range names {
		v := h.Headers[k]
		if !headerTokenRE.MatchString(k) || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, refusedErr("{{http.headers}}: header %q has an invalid name or a control character in its value", k)
		}
		out = append(out, flag, k+": "+v)
	}
	return out, nil
}

// headerTokenRE is an HTTP header name (an RFC 9110 token).
var headerTokenRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}$`)
