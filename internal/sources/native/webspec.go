package native

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// WebSpec discovers a host's machine-readable API surface: an exposed GraphQL endpoint
// with introspection enabled (which dumps the entire schema), and published
// OpenAPI/Swagger specifications (which list every endpoint and parameter). Both reveal
// attack surface a crawler never links to. It is active: it probes the host.
type WebSpec struct {
	Client Doer
}

// NewWebSpec returns a web-spec prober with a bounded client.
func NewWebSpec() *WebSpec {
	return &WebSpec{Client: newProbeClient(10 * time.Second)}
}

// Capability marks it active, consuming a host and producing endpoints and findings.
func (w *WebSpec) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/webspec",
		Consumes: []graph.EntityType{graph.TypeHost, graph.TypeIP, graph.TypeService},
		Produces: []graph.EntityType{graph.TypeEndpoint, graph.TypeFinding},
		Passive:  false,
		Heavy:    true, // several probes per host
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (w *WebSpec) Available(sources.Env) bool { return true }

var graphqlPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/query", "/graphiql"}

var specPaths = []string{
	"/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs", "/v3/api-docs",
	"/swagger/v1/swagger.json", "/.well-known/openapi.json", "/api/swagger.json", "/openapi.yaml",
}

const introspectionQuery = `{"query":"{__schema{queryType{name}}}"}`

// Collect probes the host once a working scheme is found.
func (w *WebSpec) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host := in.Key
	base, ok := w.base(ctx, host)
	if !ok {
		return nil
	}
	typ := in.Type
	if typ == "" {
		typ = graph.TypeHost
	}
	self := sink.Entity(typ, host, host)
	w.probeGraphQL(ctx, base, self, sink)
	w.probeSpecs(ctx, base, self, sink)
	return nil
}

// base returns the scheme+host that answers on "/", or false.
func (w *WebSpec) base(ctx context.Context, host string) (string, bool) {
	for _, scheme := range []string{"https://", "http://"} {
		if _, status := w.req(ctx, http.MethodGet, scheme+host+"/", ""); status != 0 {
			return scheme + host, true
		}
	}
	return "", false
}

// probeGraphQL sends an introspection query to the common GraphQL paths; a schema in
// the response means introspection is enabled.
func (w *WebSpec) probeGraphQL(ctx context.Context, base string, self graph.Ref, sink sources.Sink) {
	for _, p := range graphqlPaths {
		body, status := w.req(ctx, http.MethodPost, base+p, introspectionQuery)
		if status != http.StatusOK || !bytes.Contains(body, []byte("__schema")) && !bytes.Contains(body, []byte("queryType")) {
			continue
		}
		u := base + p
		sink.Entity(graph.TypeURL, u, u)
		sink.Fact(self, "finding", "medium graphql-introspection-enabled", 0.8)
		sink.Fact(self, "exposure", "graphql_introspection", 0.8)
		w.probeGraphQLDeep(ctx, u, sink, self)
		return
	}
}

// probeSpecs fetches the common API-spec paths and lifts each declared path into an
// endpoint entity and a concrete URL, so the crawler and active checks inspect the
// API surface the spec describes even when no page links to it.
func (w *WebSpec) probeSpecs(ctx context.Context, base string, self graph.Ref, sink sources.Sink) {
	for _, p := range specPaths {
		body, status := w.req(ctx, http.MethodGet, base+p, "")
		if status != http.StatusOK || !looksLikeSpec(body) {
			continue
		}
		u := base + p
		ue := sink.Entity(graph.TypeURL, u, u)
		sink.Fact(self, "finding", "low exposed-api-spec", 0.7)
		sink.Fact(self, "exposure", "exposed_api_spec", 0.7)
		for _, path := range specPathsOf(body) {
			ep := sink.Entity(graph.TypeEndpoint, path, path)
			sink.Edge(ue, ep, graph.RelHasEndpoint, 0.8)
			concrete := concreteSpecURL(base, path)
			if concrete == "" {
				continue
			}
			sink.Entity(graph.TypeURL, concrete, concrete)
		}
		w.probeSpecOperations(ctx, base, body, sink)
		w.probeSpecQueryParameters(ctx, base, body, sink)
		return
	}
}

type specOperation struct {
	method string
	path   string
	fields []string
}

// specSafeJSONPathRe limits schema-aware body probing to read-like operations.
// State-changing paths, destructive verbs and auth endpoints are handled
// elsewhere or skipped to avoid mutating target data.
var specSafeJSONPathRe = regexp.MustCompile(`(?i)(search|query|lookup|find|filter|preview|validate|check|calculate|render|translate)`)

// probeSpecOperations sends bounded JSON XSS/SQLi/SSRF probes to read-like POST/
// PUT/PATCH operations described by an OpenAPI document, using field names from
// the request-body schema.
func (w *WebSpec) probeSpecOperations(ctx context.Context, base string, specBody []byte, sink sources.Sink) {
	ops := specOperations(specBody)
	for i, op := range ops {
		if i >= 20 {
			break
		}
		if len(op.fields) == 0 || !specSafeJSONPathRe.MatchString(op.path) ||
			jsonAuthPathRe.MatchString(op.path) || sensitiveFormRe.MatchString(op.path) {
			continue
		}
		concrete := concreteSpecURL(base, op.path)
		if concrete == "" {
			continue
		}
		target := sink.Entity(graph.TypeURL, concrete, concrete)
		fields := op.fields
		if len(fields) > 4 {
			fields = fields[:4]
		}
		payload := map[string]any{}
		for _, f := range fields {
			payload[f] = "test"
		}
		baseResp, baseStatus := w.jsonRequest(ctx, op.method, concrete, payload)
		if baseStatus == 0 || baseStatus == http.StatusNotFound || baseStatus == http.StatusMethodNotAllowed || baseStatus == http.StatusUnsupportedMediaType {
			continue
		}
		lowerBase := strings.ToLower(string(baseResp))
		xssFound, sqliFound, ssrfFound := false, false, false
		typeFound := false
		for _, field := range fields {
			if !typeFound {
				for _, variant := range jsonTypeVariants {
					p := cloneJSONMap(payload)
					p[field] = variant.value
					body, status := w.jsonRequest(ctx, op.method, concrete, p)
					if debugSignature(string(body)) && !debugSignature(string(baseResp)) {
						sink.Fact(target, "finding", "high server-debug-trace "+field, 0.8)
						sink.Fact(target, "exposure", "server_debug", 0.8)
						typeFound = true
						break
					}
					if status >= 500 && baseStatus < 500 {
						sink.Fact(target, "finding", "medium type-confusion "+field, 0.75)
						sink.Fact(target, "exposure", "type_confusion", 0.75)
						typeFound = true
						break
					}
				}
			}
			if !xssFound {
				p := cloneJSONMap(payload)
				p[field] = xssMarker
				body, status := w.jsonRequest(ctx, op.method, concrete, p)
				if status >= 200 && status < 400 && strings.Contains(string(body), xssMarker) && !strings.Contains(lowerBase, strings.ToLower(xssMarker)) {
					sink.Fact(target, "finding", "high reflected-xss "+field, 0.85)
					sink.Fact(target, "exposure", "reflected_xss", 0.85)
					xssFound = true
				}
			}
			if !sqliFound {
				p := cloneJSONMap(payload)
				p[field] = "falx'"
				body, _ := w.jsonRequest(ctx, op.method, concrete, p)
				lower := strings.ToLower(string(body))
				for _, sig := range sqliErrors {
					if strings.Contains(lower, sig) && !strings.Contains(lowerBase, sig) {
						sink.Fact(target, "finding", "high sql-injection "+field, 0.85)
						sink.Fact(target, "exposure", "sql_injection", 0.85)
						sqliFound = true
						break
					}
				}
			}
			if !ssrfFound && ssrfParams[strings.ToLower(field)] {
				callback, wait, cleanup, ok := startSSRFProbe(concrete)
				if ok {
					p := cloneJSONMap(payload)
					p[field] = callback
					_, _ = w.jsonRequest(ctx, op.method, concrete, p)
					if wait(ctx) {
						sink.Fact(target, "finding", "high ssrf "+field, 0.85)
						sink.Fact(target, "exposure", "ssrf", 0.85)
						ssrfFound = true
					}
					cleanup()
				}
			}
		}
	}
}

func (w *WebSpec) jsonRequest(ctx context.Context, method, rawURL string, payload map[string]any) ([]byte, int) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0
	}
	return w.req(ctx, method, rawURL, string(raw))
}

func cloneJSONMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func specOperations(body []byte) []specOperation {
	var doc struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
		Definitions map[string]json.RawMessage `json:"definitions"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	var out []specOperation
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		item := doc.Paths[path]
		methods := make([]string, 0, len(item))
		for m := range item {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		for _, method := range methods {
			switch strings.ToLower(method) {
			case "post", "put", "patch":
			default:
				continue
			}
			rawOp := item[method]
			var op struct {
				RequestBody struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
				Parameters []struct {
					In     string          `json:"in"`
					Schema json.RawMessage `json:"schema"`
				} `json:"parameters"`
			}
			if json.Unmarshal(rawOp, &op) != nil {
				continue
			}
			var schema json.RawMessage
			if mt, ok := op.RequestBody.Content["application/json"]; ok {
				schema = mt.Schema
			}
			if len(schema) == 0 {
				for ct, mt := range op.RequestBody.Content {
					if strings.Contains(ct, "json") {
						schema = mt.Schema
						break
					}
				}
			}
			if len(schema) == 0 {
				for _, p := range op.Parameters {
					if strings.EqualFold(p.In, "body") && len(p.Schema) > 0 {
						schema = p.Schema
						break
					}
				}
			}
			fields := schemaFields(schema, doc.Components.Schemas, doc.Definitions, 0, map[string]bool{})
			out = append(out, specOperation{method: strings.ToUpper(method), path: path, fields: fields})
		}
	}
	return out
}

func schemaFields(raw json.RawMessage, components, definitions map[string]json.RawMessage, depth int, seen map[string]bool) []string {
	if len(raw) == 0 || depth > 4 {
		return nil
	}
	var s struct {
		Ref        string                     `json:"$ref"`
		Properties map[string]json.RawMessage `json:"properties"`
		AllOf      []json.RawMessage          `json:"allOf"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	if s.Ref != "" {
		name := s.Ref[strings.LastIndex(s.Ref, "/")+1:]
		if seen[name] {
			return nil
		}
		seen[name] = true
		if sub, ok := components[name]; ok {
			return schemaFields(sub, components, definitions, depth+1, seen)
		}
		if sub, ok := definitions[name]; ok {
			return schemaFields(sub, components, definitions, depth+1, seen)
		}
		return nil
	}
	seenField := map[string]bool{}
	var out []string
	for _, sub := range s.AllOf {
		for _, f := range schemaFields(sub, components, definitions, depth+1, seen) {
			if !seenField[f] {
				seenField[f] = true
				out = append(out, f)
			}
		}
	}
	for name := range s.Properties {
		if !seenField[name] {
			seenField[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

var specParamRe = regexp.MustCompile(`\{[^/{}]+\}`)

// concreteSpecURL turns a declared path into a GET-able URL, filling path
// parameters with a harmless value. Paths that could change or delete data are
// not materialised, because the active checks request every URL they receive.
func concreteSpecURL(base, path string) string {
	path = strings.TrimSpace(path)
	if path == "" || !strings.HasPrefix(path, "/") || sensitiveFormRe.MatchString(path) {
		return ""
	}
	concrete := specParamRe.ReplaceAllString(path, "1")
	return strings.TrimRight(base, "/") + concrete
}

// looksLikeSpec reports whether a body is an OpenAPI/Swagger document.
func looksLikeSpec(body []byte) bool {
	return bytes.Contains(body, []byte(`"swagger"`)) || bytes.Contains(body, []byte(`"openapi"`)) ||
		(bytes.Contains(body, []byte(`"paths"`)) && bytes.Contains(body, []byte(`"info"`)))
}

// specPathsOf extracts the declared endpoint paths from an OpenAPI document.
func specPathsOf(body []byte) []string {
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	out := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
		if len(out) >= 500 {
			break
		}
	}
	return out
}

// req issues one request (body for POST) and returns a bounded body and status, or 0.
func (w *WebSpec) req(ctx context.Context, method, rawURL, reqBody string) ([]byte, int) {
	var rdr *strings.Reader
	if reqBody != "" {
		rdr = strings.NewReader(reqBody)
	}
	var req *http.Request
	var err error
	if rdr != nil {
		req, err = http.NewRequestWithContext(ctx, method, rawURL, rdr)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, rawURL, nil)
	}
	if err != nil {
		return nil, 0
	}
	req.Header.Set("User-Agent", "fal-x")
	if reqBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	body := readBounded(resp.Body, 512<<10)
	return body, resp.StatusCode
}

type specQueryParam struct {
	Name string `json:"name"`
	In   string `json:"in"`
}

// probeSpecQueryParameters turns OpenAPI query parameter declarations into
// concrete URLs so the URL-level fuzzers exercise every documented input.
func (w *WebSpec) probeSpecQueryParameters(ctx context.Context, base string, specBody []byte, sink sources.Sink) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(specBody, &doc) != nil {
		return
	}
	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	emitted := 0
	for _, path := range paths {
		item := doc.Paths[path]
		var pathParams []specQueryParam
		if raw, ok := item["parameters"]; ok {
			_ = json.Unmarshal(raw, &pathParams)
		}
		methods := make([]string, 0, len(item))
		for m := range item {
			if m != "parameters" {
				methods = append(methods, m)
			}
		}
		sort.Strings(methods)
		for _, method := range methods {
			params := append([]specQueryParam(nil), pathParams...)
			var op struct {
				Parameters []specQueryParam `json:"parameters"`
			}
			if json.Unmarshal(item[method], &op) == nil {
				params = append(params, op.Parameters...)
			}
			concrete := concreteSpecURL(base, path)
			if concrete == "" {
				continue
			}
			u, err := url.Parse(concrete)
			if err != nil {
				continue
			}
			q := u.Query()
			count := 0
			for _, p := range params {
				if !strings.EqualFold(p.In, "query") || strings.TrimSpace(p.Name) == "" {
					continue
				}
				q.Set(p.Name, "test")
				count++
			}
			if count == 0 {
				continue
			}
			u.RawQuery = q.Encode()
			sink.Entity(graph.TypeURL, u.String(), u.String())
			emitted++
			if emitted >= 100 {
				return
			}
		}
	}
}
