package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestDirBustFindsDistinctPathsAndSkipsNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("home"))
		case "/dashboard":
			_, _ = w.Write([]byte("<html><title>Dashboard</title>app</html>"))
		case "/api/v1":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("auth required"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	d := NewDirBust()
	d.Client = srv.Client()
	s := &recSink{}
	if err := d.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/dashboard") {
		t.Errorf("expected /dashboard URL, entities=%+v", s.entities)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/api/v1") {
		t.Errorf("expected /api/v1 URL from 401 response, entities=%+v", s.entities)
	}
	for _, e := range s.entities {
		if strings.Contains(e.key, "robots.txt") || strings.Contains(e.key, "server-status") {
			t.Errorf("missing paths must not be emitted: %+v", e)
		}
	}
}

func TestDirBustFindsBackupVariantsOfDiscoveredPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("home"))
		case "/config":
			_, _ = w.Write([]byte("normal config page"))
		case "/config.bak":
			_, _ = w.Write([]byte("backup config with DB_PASSWORD=secret"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := NewDirBust()
	d.Client = srv.Client()
	s := &recSink{}
	if err := d.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium exposed-backup-file /config.bak") {
		t.Errorf("expected backup variant finding, facts=%+v", s.facts)
	}
}

func TestDirBustSoftFourOhFourIsSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>single page app catch-all</html>"))
	}))
	defer srv.Close()
	d := NewDirBust()
	d.Client = srv.Client()
	s := &recSink{}
	if err := d.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.entities {
		if e.t == graph.TypeURL {
			t.Errorf("soft-404 catch-all must not yield discovered URLs: %+v", e)
		}
	}
}

func TestTechnologyPaths(t *testing.T) {
	body := []byte(`<html><head><script src="/_next/static/app.js"></script></head><body>wp-content and django csrfmiddlewaretoken</body></html>`)
	paths := technologyPaths(body)
	joined := strings.Join(paths, ",")
	for _, want := range []string{"wp-json/wp/v2/users", "admin/", "_next/data"} {
		if !strings.Contains(joined, want) {
			t.Errorf("technology paths missing %q: %v", want, paths)
		}
	}
}
