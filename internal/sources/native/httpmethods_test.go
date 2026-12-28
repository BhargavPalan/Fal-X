package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestHTTPMethodsDetectsTrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS, TRACE")
			w.WriteHeader(http.StatusOK)
		case http.MethodTrace:
			_, _ = w.Write([]byte("TRACE / HTTP/1.1\r\nHost: " + r.Host + "\r\n\r\n")) //nolint:gosec // intentionally reflective TRACE fixture
		default:
			_, _ = w.Write([]byte("home"))
		}
	}))
	defer srv.Close()

	m := NewHTTPMethods()
	m.Client = srv.Client()
	host := strings.TrimPrefix(srv.URL, "http://")
	s := &recSink{}
	if err := m.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium http-trace-enabled "+srv.URL) {
		// The probe tries https first (fails fast on the plain server) and then
		// succeeds on http.
		t.Errorf("expected http-trace finding, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "http_trace") {
		t.Errorf("expected http_trace exposure, facts=%+v", s.facts)
	}
}

func TestHTTPMethodsSafeServerIsSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	m := NewHTTPMethods()
	m.Client = srv.Client()
	s := &recSink{}
	if err := m.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.facts {
		if f.key == "finding" {
			t.Errorf("safe server should produce no finding, facts=%+v", s.facts)
		}
	}
}
