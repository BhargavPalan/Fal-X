package native

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// SmartFuzz is a coverage-oriented mutation fuzzer. It discovers injection
// points from query parameters, safe forms, JSON responses and request headers,
// calibrates each point against a benign canary, and looks for repeatable
// security behaviour: injection signatures, debug traces, timing differences
// and structural response anomalies. It is designed to surface unknown bugs,
// not only the fixed payload list.
type SmartFuzz struct {
	Client Doer

	mu    sync.Mutex
	hosts map[string]int
	seen  map[string]bool
}

// NewSmartFuzz returns the mutation fuzzer.
func NewSmartFuzz() *SmartFuzz {
	c := newProbeClient(12 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &SmartFuzz{Client: c}
}

// Capability marks it active, heavy and consuming a URL.
func (f *SmartFuzz) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/smartfuzz",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available is always true; it uses the standard library.
func (f *SmartFuzz) Available(sources.Env) bool { return true }

const (
	maxFuzzURLsPerHost  = 8
	maxFuzzRequestsURL  = 180
	maxFuzzQueryPoints  = 10
	maxFuzzJSONPoints   = 8
	maxFuzzHeaderPoints = 3
	maxFuzzFormPoints   = 8
	fuzzOriginal        = "__FALX_ORIGINAL__"
)

func (f *SmartFuzz) once(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if f.seen[key] {
		return false
	}
	f.seen[key] = true
	return true
}

type fuzzPoint struct {
	kind      string // query, query-dup, form, json, header, path
	name      string
	value     string
	rawURL    string
	form      postForm
	header    string
	jsonBase  map[string]any
	jsonValue any
	pathIndex int
}

type fuzzPayload struct {
	class    string
	value    string
	expect   string
	kind     string // sql, xss, ssti, traversal, command, crlf, time, anomaly, type
	marker   string
	time     bool
	typeOnly bool
}

type fuzzResponse struct {
	body    []byte
	status  int
	ctype   string
	header  http.Header
	elapsed time.Duration
	ok      bool
}

// Collect fuzzes the injection points on one URL.
func (f *SmartFuzz) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if sources.IsStaticAssetURL(in.Key) || sources.IsLogoutURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	f.mu.Lock()
	if f.hosts == nil {
		f.hosts = map[string]int{}
	}
	if f.hosts[u.Host] >= maxFuzzURLsPerHost {
		f.mu.Unlock()
		return nil
	}
	f.hosts[u.Host]++
	f.mu.Unlock()

	wv := &WebVuln{Client: f.Client}
	body, status, ctype, ok := wv.get(ctx, in.Key)
	if !ok || status >= 500 {
		return nil
	}
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)
	budget := maxFuzzRequestsURL
	for _, point := range f.points(u, body, ctype, status) {
		if budget <= 0 || ctx.Err() != nil {
			break
		}
		f.fuzzPoint(ctx, sink, self, point, &budget)
	}
	return nil
}

func (f *SmartFuzz) points(u *url.URL, body []byte, ctype string, status int) []fuzzPoint {
	var out []fuzzPoint
	q := u.Query()
	names := sortedMapKeys(q)
	for i, name := range names {
		if i >= maxFuzzQueryPoints || name == "" {
			break
		}
		out = append(out, fuzzPoint{kind: "query", name: name, value: q.Get(name), rawURL: u.String()})
	}
	if len(names) > 0 {
		out = append(out, fuzzPoint{kind: "query-dup", name: names[0], value: q.Get(names[0]), rawURL: u.String()})
	}
	if strings.Contains(strings.ToLower(ctype), "json") {
		var obj map[string]any
		if json.Unmarshal(body, &obj) == nil {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for i, k := range keys {
				if i >= maxFuzzJSONPoints {
					break
				}
				out = append(out, fuzzPoint{kind: "json", name: k, value: fuzzOriginal, rawURL: u.String(), jsonBase: obj, jsonValue: obj[k]})
			}
		}
	}
	if isHTML(ctype) {
		for i, form := range postForms(body, u) {
			if i >= 2 || form.action == "" {
				continue
			}
			fu, err := url.Parse(form.action)
			if err != nil || !strings.EqualFold(fu.Host, u.Host) {
				continue
			}
			for _, field := range form.fields {
				out = append(out, fuzzPoint{kind: "form", name: field.name, value: form.values.Get(field.name), rawURL: u.String(), form: form})
				if len(out) >= maxFuzzFormPoints+maxFuzzQueryPoints+maxFuzzJSONPoints+2 {
					break
				}
			}
		}
	}
	if status >= 200 && status < 400 {
		for _, h := range []string{"X-Forwarded-For", "Referer", "X-Api-Version"} {
			out = append(out, fuzzPoint{kind: "header", name: h, header: h, value: "falx", rawURL: u.String()})
		}
	}
	out = append(out, pathInjectionPoints(u)...)
	return out
}

func (f *SmartFuzz) send(ctx context.Context, point fuzzPoint, value string) fuzzResponse {
	wv := &WebVuln{Client: f.Client}
	switch point.kind {
	case "query":
		u, _ := url.Parse(point.rawURL)
		return f.request(ctx, http.MethodGet, withParam(u, point.name, value), nil, "")
	case "query-dup":
		u, _ := url.Parse(point.rawURL)
		next := *u
		q := next.Query()
		q.Add(point.name, value)
		next.RawQuery = q.Encode()
		return f.request(ctx, http.MethodGet, next.String(), nil, "")
	case "form":
		vals := cloneValues(point.form.values)
		vals.Set(point.name, value)
		return f.request(ctx, http.MethodPost, point.form.action, []byte(vals.Encode()), "application/x-www-form-urlencoded")
	case "json":
		body := map[string]any{}
		for k, v := range point.jsonBase {
			body[k] = v
		}
		if value == fuzzOriginal {
			body[point.name] = point.jsonValue
		} else {
			body[point.name] = jsonMutation(value)
		}
		raw, _ := json.Marshal(body)
		return f.request(ctx, http.MethodPost, point.rawURL, raw, "application/json")
	case "path":
		return f.request(ctx, http.MethodGet, pathWithSegment(point.rawURL, point.pathIndex, value), nil, "")
	case "header":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, point.rawURL, nil)
		if err != nil {
			return fuzzResponse{}
		}
		req.Header.Set("User-Agent", "fal-x")
		req.Header.Set(point.header, value)
		start := time.Now()
		resp, err := wv.Client.Do(req)
		if err != nil {
			return fuzzResponse{}
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
		return fuzzResponse{body: b, status: resp.StatusCode, ctype: strings.ToLower(resp.Header.Get("Content-Type")), header: resp.Header, elapsed: time.Since(start), ok: true}
	}
	return fuzzResponse{}
}

func (f *SmartFuzz) request(ctx context.Context, method, rawURL string, body []byte, contentType string) fuzzResponse {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return fuzzResponse{}
	}
	req.Header.Set("User-Agent", "fal-x")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	start := time.Now()
	resp, err := f.Client.Do(req)
	if err != nil {
		return fuzzResponse{}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return fuzzResponse{body: b, status: resp.StatusCode, ctype: strings.ToLower(resp.Header.Get("Content-Type")), header: resp.Header, elapsed: time.Since(start), ok: true}
}

var jsonTypeVariants = []struct {
	name  string
	value any
}{
	{"integer", 1337},
	{"boolean", true},
	{"null", nil},
	{"array", []any{"test"}},
	{"object", map[string]any{"x": "y"}},
	{"empty-array", []any{}},
	{"empty-object", map[string]any{}},
}

func jsonMutation(value string) any {
	if strings.HasPrefix(value, "__FALX_TYPE__:") {
		switch strings.TrimPrefix(value, "__FALX_TYPE__:") {
		case "integer":
			return 1337
		case "boolean":
			return true
		case "null":
			return nil
		case "array":
			return []any{"test"}
		case "object":
			return map[string]any{"x": "y"}
		case "empty-array":
			return []any{}
		case "empty-object":
			return map[string]any{}
		}
	}
	return value
}

func fuzzPayloads(nonce string) []fuzzPayload {
	return []fuzzPayload{
		{class: "sql-injection", value: "falx'", kind: "sql"},
		{class: "sql-injection", value: "falx\" OR \"1\"=\"1", kind: "anomaly"},
		{class: "sql-injection-blind", value: "falx' AND SLEEP(1.3)-- -", kind: "time", time: true},
		{class: "sql-injection-blind", value: "falx';WAITFOR DELAY '0:0:1.3'--", kind: "time", time: true},
		{class: "xss", value: xssMarker, kind: "xss"},
		{class: "ssti", value: "falx{{1337*7}}", kind: "ssti", expect: "9359"},
		{class: "ssti", value: "falx${1337*7}", kind: "ssti", expect: "49"},
		{class: "ssti", value: "falx<%= 1337*7 %>", kind: "ssti", expect: "9359"},
		{class: "ssti", value: "falx#{1337*7}", kind: "ssti", expect: "9359"},
		{class: "path-traversal", value: "../../../../../../etc/passwd", kind: "traversal", expect: "root:x:0:0:"},
		{class: "path-traversal", value: "..\\..\\..\\..\\windows\\win.ini", kind: "traversal", expect: "[fonts]"},
		{class: "os-command-injection", value: ";printf 'falx\\ncmd';", kind: "command"},
		{class: "os-command-injection", value: "& echo falx & echo cmd", kind: "command"},
		{class: "crlf-injection", value: "falx\r\nX-Falx-Fuzz: " + nonce, kind: "crlf", marker: nonce},
		{class: "response-anomaly", value: "falx\"()[]{}\\%☃", kind: "anomaly", typeOnly: true},
		{class: "response-anomaly", value: strings.Repeat("A", 8192), kind: "anomaly", typeOnly: true},
		{class: "response-anomaly", value: "%EF%BF%BD%FF%00", kind: "anomaly", typeOnly: true},
		{class: "response-anomaly", value: "%s%s%s%s%n%n%n%n", kind: "anomaly", typeOnly: true},
		{class: "response-anomaly", value: "{{7*7}}${7*7}<%= 7*7 %>", kind: "anomaly", typeOnly: true},
	}
}

func (f *SmartFuzz) fuzzPoint(ctx context.Context, sink sources.Sink, self graph.Ref, point fuzzPoint, budget *int) {
	nonce := randomNonce()[:10]
	baseline := f.send(ctx, point, point.value)
	*budget--
	if !baseline.ok || baseline.status >= 500 {
		return
	}
	canary := f.send(ctx, point, "falx"+nonce)
	*budget--
	if !canary.ok {
		return
	}
	stable := responseStable(baseline, canary)
	payloads := fuzzPayloads(nonce)
	// Type mutations are only meaningful for JSON points.
	if point.kind == "json" {
		for _, v := range jsonTypeVariants {
			payloads = append(payloads, fuzzPayload{class: "type-confusion", value: "__FALX_TYPE__:" + v.name, kind: "type", typeOnly: true})
		}
	}
	for _, p := range payloads {
		if *budget <= 0 || ctx.Err() != nil {
			return
		}
		var finding *fuzzFinding
		for _, variant := range expandFuzzPayload(p) {
			if *budget <= 0 {
				break
			}
			vp := p
			vp.value = variant
			resp := f.send(ctx, point, vp.value)
			*budget--
			if !resp.ok {
				continue
			}
			finding = f.evaluate(point, vp, baseline, canary, resp, stable)
			if finding != nil {
				if !f.confirm(ctx, point, vp, finding, baseline, canary, budget) {
					finding = nil
					continue
				}
				if finding.exposure == "server_error" || finding.exposure == "server_debug" || finding.exposure == "type_confusion" {
					if minimal := f.minimize(ctx, point, vp, finding.exposure, baseline, canary, budget); minimal != "" && len(minimal) < len(vp.value) {
						finding.evidence += "; minimal trigger " + strconvQuote(minimal)
						finding.repro = f.repro(point, minimal)
					}
				}
				break
			}
		}
		if finding == nil {
			continue
		}
		if !f.once(point.kind + ":" + point.rawURL + ":" + point.name + ":" + p.class + ":" + finding.value) {
			continue
		}
		self := sink.Entity(graph.TypeURL, point.rawURL, point.rawURL)
		recordWebFinding(sink, self, finding.value, finding.exposure, finding.evidence, finding.repro, finding.confidence)
	}
}

type fuzzFinding struct {
	value      string
	exposure   string
	evidence   string
	repro      string
	confidence float64
}

func (f *SmartFuzz) evaluate(point fuzzPoint, p fuzzPayload, baseline, canary, resp fuzzResponse, stable bool) *fuzzFinding {
	base, can := string(baseline.body), string(canary.body)
	body := string(resp.body)
	lower := strings.ToLower(body)
	value := p.class + " " + point.name
	repro := f.repro(point, p.value)
	switch p.kind {
	case "sql":
		for _, sig := range sqliErrors {
			if strings.Contains(lower, sig) && !strings.Contains(strings.ToLower(base), sig) && !strings.Contains(strings.ToLower(can), sig) {
				return &fuzzFinding{"high " + value, "sql_injection", "parameter " + point.name + " produced database error " + strconvQuote(sig), repro, 0.85}
			}
		}
	case "xss":
		if strings.Contains(body, xssMarker) && !strings.Contains(base, xssMarker) && !strings.Contains(can, xssMarker) {
			return &fuzzFinding{"high reflected-xss " + point.name, "reflected_xss", "XSS marker reflected unescaped for " + point.kind + " " + point.name, repro, 0.85}
		}
	case "ssti":
		if p.expect != "" && strings.Contains(body, p.expect) && !strings.Contains(base, p.expect) && !strings.Contains(can, p.expect) {
			return &fuzzFinding{"high ssti " + point.name, "ssti", "template expression " + p.value + " rendered " + p.expect, repro, 0.85}
		}
	case "traversal":
		if p.expect != "" && strings.Contains(body, p.expect) && !strings.Contains(base, p.expect) && !strings.Contains(can, p.expect) {
			return &fuzzFinding{"high path-traversal " + point.name, "path_traversal", "file content signature " + p.expect + " returned for payload " + p.value, repro, 0.85}
		}
	case "command":
		if cmdEchoRe.Match(resp.body) && !cmdEchoRe.Match(baseline.body) && !cmdEchoRe.Match(canary.body) {
			return &fuzzFinding{"high os-command-injection " + point.name, "os_command_injection", "command echo output observed for payload " + p.value, repro, 0.85}
		}
	case "crlf":
		if p.marker != "" && resp.header != nil && strings.Contains(strings.ToLower(resp.header.Get("X-Falx-Fuzz")), strings.ToLower(p.marker)) {
			return &fuzzFinding{"medium crlf-injection " + point.name, "crlf_injection", "injected header X-Falx-Fuzz appeared in the response", repro, 0.8}
		}
	case "time":
		if resp.elapsed >= 1200*time.Millisecond && resp.elapsed >= baseline.elapsed+800*time.Millisecond && resp.elapsed >= canary.elapsed+800*time.Millisecond {
			return &fuzzFinding{"high blind-injection-timing " + point.name, "blind_injection", "payload delayed the response by " + resp.elapsed.Round(time.Millisecond).String() + " (baseline " + baseline.elapsed.Round(time.Millisecond).String() + ", canary " + canary.elapsed.Round(time.Millisecond).String() + ")", repro, 0.78}
		}
	case "type":
		if debugSignature(body) && !debugSignature(base) && !debugSignature(can) {
			return &fuzzFinding{"medium type-confusion " + point.name, "type_confusion", "JSON type mutation triggered a server debug/error response", repro, 0.75}
		}
		if resp.status >= 500 && baseline.status < 500 && canary.status < 500 {
			return &fuzzFinding{"medium type-confusion " + point.name, "type_confusion", "JSON type mutation triggered HTTP " + itoa(resp.status), repro, 0.7}
		}
	case "anomaly":
		if debugSignature(body) && !debugSignature(base) && !debugSignature(can) {
			return &fuzzFinding{"high server-debug-trace " + point.name, "server_debug", "input triggered a server debug/stack trace", repro, 0.8}
		}
		if resp.status >= 500 && baseline.status < 500 && canary.status < 500 {
			return &fuzzFinding{"medium server-error-triggered " + point.name, "server_error", "input triggered HTTP " + itoa(resp.status), repro, 0.7}
		}
		if stable && p.typeOnly && resp.status == baseline.status && normalizeFuzzBody(body) != normalizeFuzzBody(base) {
			return &fuzzFinding{"low response-anomaly " + point.name, "response_anomaly", "mutated input produced a materially different stable response", repro, 0.45}
		}
	}
	// A debug trace or 5xx from any payload is useful even when the specific
	// class probe was not the trigger.
	if p.kind != "anomaly" && p.kind != "type" {
		if debugSignature(body) && !debugSignature(base) && !debugSignature(can) {
			return &fuzzFinding{"high server-debug-trace " + point.name, "server_debug", "payload triggered a server debug/stack trace", repro, 0.8}
		}
		if resp.status >= 500 && baseline.status < 500 && canary.status < 500 {
			return &fuzzFinding{"medium server-error-triggered " + point.name, "server_error", "payload triggered HTTP " + itoa(resp.status), repro, 0.68}
		}
	}
	return nil
}

func (f *SmartFuzz) repro(point fuzzPoint, payload string) string {
	switch point.kind {
	case "query":
		u, _ := url.Parse(point.rawURL)
		return "curl -sSk '" + withParam(u, point.name, payload) + "'"
	case "query-dup":
		u, _ := url.Parse(point.rawURL)
		next := *u
		q := next.Query()
		q.Add(point.name, payload)
		next.RawQuery = q.Encode()
		return "curl -sSk '" + next.String() + "'"
	case "form":
		vals := cloneValues(point.form.values)
		vals.Set(point.name, payload)
		return "curl -sSk -X POST -d '" + vals.Encode() + "' '" + point.form.action + "'"
	case "json":
		body := map[string]any{}
		for k, v := range point.jsonBase {
			body[k] = v
		}
		if payload == fuzzOriginal {
			body[point.name] = point.jsonValue
		} else {
			body[point.name] = jsonMutation(payload)
		}
		raw, _ := json.Marshal(body)
		return "curl -sSk -X POST -H 'Content-Type: application/json' -d '" + string(raw) + "' '" + point.rawURL + "'"
	case "path":
		return "curl -sSk '" + pathWithSegment(point.rawURL, point.pathIndex, payload) + "'"
	case "header":
		return "curl -sSk -H '" + point.header + ": " + strings.ReplaceAll(payload, "'", "'\\''") + "' '" + point.rawURL + "'"
	}
	return ""
}

var debugSignatureRe = regexp.MustCompile(`(?i)(traceback \(most recent call last\)|panic:|stack trace:|fatal error:|stacktrace|at [a-z0-9_.$]+\([^)]*\)|exception in thread|unhandled exception|microsoft ole db|syntaxerror:|typeerror:|referenceerror:|warning: [a-z_]+\(\))`)

func debugSignature(body string) bool {
	return debugSignatureRe.MatchString(body)
}

var fuzzTokenRe = regexp.MustCompile(`[A-Za-z0-9_\-]{12,}|\d+`)

func normalizeFuzzBody(body string) string {
	s := strings.ToLower(strings.TrimSpace(body))
	if s == "" {
		return ""
	}
	s = fuzzTokenRe.ReplaceAllString(s, "#")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func responseStable(a, b fuzzResponse) bool {
	return a.status == b.status && a.ctype == b.ctype && normalizeFuzzBody(string(a.body)) == normalizeFuzzBody(string(b.body))
}

func expandFuzzPayload(p fuzzPayload) []string {
	out := []string{p.value}
	if p.kind == "sql" || p.kind == "anomaly" || p.kind == "xss" || p.kind == "ssti" {
		if strings.Contains(p.value, " ") {
			out = append(out, strings.ReplaceAll(p.value, " ", "/**/"))
		}
		if !strings.Contains(p.value, "%") {
			out = append(out, url.QueryEscape(p.value))
		}
		if p.kind == "sql" && strings.ContainsAny(p.value, "abcdefghijklmnopqrstuvwxyz") {
			out = append(out, strings.ToUpper(p.value))
		}
	}
	// Bound expansion so one point cannot consume the whole fuzz budget.
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

func (f *SmartFuzz) confirm(ctx context.Context, point fuzzPoint, p fuzzPayload, finding *fuzzFinding, baseline, canary fuzzResponse, budget *int) bool {
	if *budget <= 0 {
		return false
	}
	resp := f.send(ctx, point, p.value)
	*budget--
	if !resp.ok {
		return false
	}
	return triggersExposure(finding.exposure, resp, baseline, canary)
}

// minimize shrinks a triggering input while preserving the same observable
// behaviour, so evidence points at the smallest useful reproduction.
func (f *SmartFuzz) minimize(ctx context.Context, point fuzzPoint, p fuzzPayload, exposure string, baseline, canary fuzzResponse, budget *int) string {
	best := p.value
	for attempts := 0; attempts < 8 && len(best) > 1; attempts++ {
		changed := false
		// Try removing each half, then single bytes, keeping the first smaller
		// candidate that still triggers.
		candidates := []string{
			best[:len(best)/2],
			best[len(best)/2:],
			best[1:],
			best[:len(best)-1],
		}
		for _, cand := range candidates {
			if cand == "" || len(cand) >= len(best) {
				continue
			}
			if *budget <= 0 {
				return best
			}
			vp := p
			vp.value = cand
			resp := f.send(ctx, point, vp.value)
			*budget--
			if resp.ok && triggersExposure(exposure, resp, baseline, canary) {
				best = cand
				changed = true
				break
			}
		}
		if !changed {
			break
		}
	}
	return best
}

func triggersExposure(exposure string, resp, baseline, canary fuzzResponse) bool {
	switch exposure {
	case "server_debug":
		return debugSignature(string(resp.body)) && !debugSignature(string(baseline.body))
	case "server_error":
		return resp.status >= 500 && baseline.status < 500 && canary.status < 500
	case "type_confusion":
		return (debugSignature(string(resp.body)) && !debugSignature(string(baseline.body))) ||
			(resp.status >= 500 && baseline.status < 500)
	case "response_anomaly":
		return resp.status == baseline.status && normalizeFuzzBody(string(resp.body)) != normalizeFuzzBody(string(baseline.body))
	case "blind_injection":
		return resp.elapsed >= 1200*time.Millisecond && resp.elapsed >= baseline.elapsed+800*time.Millisecond && resp.elapsed >= canary.elapsed+800*time.Millisecond
	}
	return true
}

var (
	numericPathSegment = regexp.MustCompile(`^[0-9]+$`)
	uuidPathSegment    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f-]{20,}$`)
	pathResourceNames  = map[string]bool{
		"users": true, "user": true, "accounts": true, "account": true,
		"orders": true, "order": true, "items": true, "item": true,
		"products": true, "files": true, "file": true, "documents": true,
		"invoices": true, "profiles": true, "records": true, "posts": true,
		"comments": true, "projects": true, "allocations": true,
	}
)

func pathInjectionPoints(u *url.URL) []fuzzPoint {
	segments := strings.Split(u.Path, "/")
	var out []fuzzPoint
	for i := 1; i < len(segments) && len(out) < 2; i++ {
		seg := segments[i]
		if seg == "" {
			continue
		}
		resource := i > 0 && pathResourceNames[strings.ToLower(segments[i-1])]
		if !resource && !numericPathSegment.MatchString(seg) && !uuidPathSegment.MatchString(seg) {
			continue
		}
		out = append(out, fuzzPoint{
			kind: "path", name: seg, value: seg, rawURL: u.String(), pathIndex: i,
		})
	}
	return out
}

func pathWithSegment(rawURL string, index int, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	segments := strings.Split(u.Path, "/")
	if index < 0 || index >= len(segments) {
		return ""
	}
	segments[index] = value
	u.Path = strings.Join(segments, "/")
	return u.String()
}
