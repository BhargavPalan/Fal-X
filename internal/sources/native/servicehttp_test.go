package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestServiceHTTPFindsApplicationOnNonstandardPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.2.1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><head><title>Lab App</title></head></html>"))
	}))
	defer srv.Close()
	svcKey := strings.TrimPrefix(srv.URL, "http://")

	s := NewServiceHTTP()
	s.Client = srv.Client()
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: svcKey}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasEntity(graph.TypeURL, srv.URL+"/") && !sink.hasEntity(graph.TypeURL, srv.URL) {
		t.Errorf("expected the served URL as a URL entity, entities=%+v", sink.entities)
	}
	if !sink.hasFact("server", "nginx/1.24.0") || !sink.hasFact("tech", "PHP/8.2.1") {
		t.Errorf("expected fingerprint facts on the service, facts=%+v", sink.facts)
	}
	foundEdge := false
	for _, rel := range sink.edges {
		if rel == graph.RelServesURL {
			foundEdge = true
		}
	}
	if !foundEdge {
		t.Errorf("expected service -> URL edge, edges=%+v", sink.edges)
	}
}

func TestServiceHTTPFindsTLSApplication(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.58")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	svcKey := strings.TrimPrefix(srv.URL, "https://")

	s := NewServiceHTTP()
	s.Client = srv.Client()
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: svcKey}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasEntity(graph.TypeURL, srv.URL+"/") && !sink.hasEntity(graph.TypeURL, srv.URL) {
		t.Errorf("expected TLS URL entity, entities=%+v", sink.entities)
	}
	if !sink.hasFact("server", "Apache/2.4.58") {
		t.Errorf("expected server fingerprint, facts=%+v", sink.facts)
	}
}

func TestServiceHTTPIgnoresMalformedOrDeadService(t *testing.T) {
	s := NewServiceHTTP()
	for _, key := range []string{"not-a-service", "127.0.0.1:1", ""} {
		sink := &recSink{}
		if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: key}, sink); err != nil {
			t.Errorf("Collect(%q) returned error: %v", key, err)
		}
		for _, e := range sink.entities {
			if e.t == graph.TypeURL {
				t.Errorf("Collect(%q) emitted URL %q", key, e.key)
			}
		}
	}
}
