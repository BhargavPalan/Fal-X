package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestCORSReflectionWithCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reflect whatever Origin was sent, and allow credentials: the worst case.
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	c := &CORS{Client: srv.Client()}
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high cors-origin-reflection-with-credentials") {
		t.Errorf("expected reflection+credentials finding, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "cors_reflect_credentials") {
		t.Errorf("expected cors exposure class, facts=%+v", s.facts)
	}
}

func TestCORSURLFindsAPISpecificMisconfiguration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/data" {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c := &CORS{Client: srv.Client()}

	// The site root has no CORS headers.
	hostSink := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, hostSink); err != nil {
		t.Fatal(err)
	}
	if len(hostSink.facts) != 0 {
		t.Errorf("root should be silent, facts=%+v", hostSink.facts)
	}

	// The API endpoint reflects an arbitrary origin with credentials.
	urlSink := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/api/data"}, urlSink); err != nil {
		t.Fatal(err)
	}
	if !urlSink.hasFact("finding", "high cors-origin-reflection-with-credentials") {
		t.Errorf("expected API CORS finding, facts=%+v", urlSink.facts)
	}
	if !urlSink.hasEntity(graph.TypeURL, srv.URL+"/api/data") {
		t.Errorf("expected finding attached to URL, entities=%+v", urlSink.entities)
	}
}

func TestCORSSafeServerIsSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok")) // no CORS headers at all
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	c := &CORS{Client: srv.Client()}
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if len(s.facts) != 0 {
		t.Errorf("a server with no CORS headers must produce no findings, got %+v", s.facts)
	}
}
