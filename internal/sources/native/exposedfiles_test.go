package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestExposedFilesDetectsGitWithSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
		case "/", "/falx-nonexistent-9f3a2b1c":
			if r.URL.Path == "/falx-nonexistent-9f3a2b1c" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("home"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	p := &ExposedFiles{Client: srv.Client()}
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high exposed-git-repository") {
		t.Errorf("expected an exposed-git finding, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "exposed_git") {
		t.Errorf("expected the exposure class, facts=%+v", s.facts)
	}
}

func TestExposedFilesWorksOnSelfSignedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
		case "/":
			_, _ = w.Write([]byte("home"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	p := NewExposedFiles()
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high exposed-git-repository") {
		t.Errorf("self-signed TLS host was skipped, facts=%+v", s.facts)
	}
}

func TestExposedFilesFindsConfigAndSqlBackupSignatures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/docker-compose.yml":
			_, _ = w.Write([]byte("services:\n  web:\n    image: nginx\n"))
		case "/backup.sql":
			_, _ = w.Write([]byte("CREATE TABLE users (id int);\n"))
		default:
			if r.URL.Path == "/" {
				_, _ = w.Write([]byte("home"))
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	p := &ExposedFiles{Client: srv.Client()}
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium exposed-config-file") {
		t.Errorf("expected config-file finding, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "exposed_config") {
		t.Errorf("expected exposed_config class, facts=%+v", s.facts)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/backup.sql") {
		t.Errorf("expected backup.sql URL entity, entities=%+v", s.entities)
	}
}

func TestExposedFilesSoftFourOhFourIsSkipped(t *testing.T) {
	// A host that answers 200 to everything, including the random path, must produce no
	// findings, because every signature check would be unreliable.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[core] this looks like a git config but is a soft 404"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	p := &ExposedFiles{Client: srv.Client()}
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.facts {
		if f.key == "finding" {
			t.Errorf("a soft-404 host must produce no findings, got %+v", f)
		}
	}
}
