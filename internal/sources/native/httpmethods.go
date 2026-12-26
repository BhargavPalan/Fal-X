package native

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// HTTPMethods checks whether a web server enables the TRACE method. A TRACE
// response that echoes the request confirms Cross-Site Tracing (XST): a
// browser-only attacker can read otherwise HttpOnly cookies or headers through
// a cross-site TRACE request. It is active, bounded to one OPTIONS and one TRACE
// request per target, and heavy so it only runs in full mode.
type HTTPMethods struct {
	Client Doer
}

// NewHTTPMethods returns the method checker with a redirect-free probe client.
func NewHTTPMethods() *HTTPMethods {
	c := newProbeClient(8 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPMethods{Client: c}
}

// Capability marks it active and heavy, consuming a web target.
func (m *HTTPMethods) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/httpmethods",
		Consumes: []graph.EntityType{graph.TypeHost, graph.TypeIP, graph.TypeService},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     1,
	}
}

// Available is always true; it uses the standard library.
func (m *HTTPMethods) Available(sources.Env) bool { return true }

// Collect probes OPTIONS for advertised methods and confirms TRACE by sending
// one TRACE request.
func (m *HTTPMethods) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host := in.Key
	for _, scheme := range []string{"https://", "http://"} {
		base := scheme + host
		allow, ok := m.options(ctx, base+"/")
		if !ok {
			continue
		}
		if !advertisesTrace(allow) || !m.traceEchoes(ctx, base+"/") {
			return nil
		}
		typ := in.Type
		if typ == "" {
			typ = graph.TypeHost
		}
		self := sink.Entity(typ, host, host)
		sink.Fact(self, "finding", "medium http-trace-enabled "+base, 0.85)
		sink.Fact(self, "exposure", "http_trace", 0.85)
		return nil
	}
	return nil
}

func (m *HTTPMethods) options(ctx context.Context, rawURL string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, rawURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := m.Client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 500 {
		return "", false
	}
	return resp.Header.Get("Allow"), true
}

// advertisesTrace reports whether an Allow header lists TRACE as a method.
func advertisesTrace(allow string) bool {
	for _, part := range strings.Split(allow, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "TRACE") {
			return true
		}
	}
	return false
}

// traceEchoes sends TRACE and confirms the response echoes the request line.
func (m *HTTPMethods) traceEchoes(ctx context.Context, rawURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodTrace, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := m.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	s := string(body)
	return strings.Contains(s, "TRACE /") || strings.Contains(s, "TRACE "+rawURL)
}
