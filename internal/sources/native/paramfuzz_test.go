package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestParamFuzzDiscoversHiddenParameter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("debug") == "falxprobe" {
			_, _ = w.Write([]byte("<html><body>debug mode enabled</body></html>"))
			return
		}
		_, _ = w.Write([]byte("<html><body>welcome home</body></html>"))
	}))
	defer srv.Close()

	p := NewParamFuzz()
	p.Client = srv.Client()
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	want := srv.URL + "/?debug=falxprobe"
	if !s.hasEntity(graph.TypeURL, want) {
		t.Errorf("expected discovered parameter URL %s, entities=%+v", want, s.entities)
	}
	if !s.hasFact("finding", "low hidden-parameter debug") {
		t.Errorf("expected hidden-parameter finding, facts=%+v", s.facts)
	}
	if !s.hasEntity(graph.TypeParameter, "debug@query") {
		t.Errorf("expected parameter entity, entities=%+v", s.entities)
	}
}

func TestParamFuzzIgnoresUnchangedPageAndRespectsHostCap(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("<html><body>static page</body></html>"))
	}))
	defer srv.Close()
	p := NewParamFuzz()
	p.Client = srv.Client()
	s := &recSink{}
	for _, path := range []string{"/", "/a", "/b", "/c", "/d", "/e"} {
		if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + path}, s); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range s.facts {
		if f.key == "finding" {
			t.Errorf("unchanged pages must not produce hidden-parameter findings: %+v", f)
		}
	}
	// 4 eligible pages: 2 baseline + len(paramWordlist) probes each.
	want := 4 * (2 + len(paramWordlist))
	if hits != want {
		t.Errorf("request count = %d, want %d (host page cap should bound work)", hits, want)
	}
}
