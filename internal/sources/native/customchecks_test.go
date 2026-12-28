package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestCustomChecksRunsYAMLDefinitionOncePerOrigin(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","version":"1.2.3-debug"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	def := `id: exposed-debug-health
name: Debug health endpoint
severity: medium
path: /health
matchers:
  - type: status
    value: 200
  - type: body_contains
    value: '"status":"ok"'
cwe: [CWE-200]
remediation: Disable debug health output.
`
	if err := os.WriteFile(filepath.Join(dir, "health.yaml"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := sources.WithEnv(context.Background(), sources.Env{CheckDirs: []string{dir}})
	c := NewCustomChecks()
	s := &recSink{}
	if err := c.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium custom-exposed-debug-health") {
		t.Errorf("expected custom check finding, facts=%+v", s.facts)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/health") {
		t.Errorf("expected target URL entity, entities=%+v", s.entities)
	}
	if !s.hasFact("exposure", "custom") {
		t.Errorf("expected custom exposure class, facts=%+v", s.facts)
	}
	var metaFound bool
	for _, f := range s.facts {
		if f.key == "custom_meta" && strings.Contains(f.value, "CWE-200") {
			metaFound = true
		}
	}
	if !metaFound {
		t.Errorf("expected custom_meta fact, facts=%+v", s.facts)
	}
	// A second URL on the same origin must not re-run the checks.
	before := hits
	s2 := &recSink{}
	if err := c.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/other"}, s2); err != nil {
		t.Fatal(err)
	}
	if hits != before {
		t.Errorf("custom checks reran on same origin: hits %d -> %d", before, hits)
	}
}

func TestCustomChecksLoadsJSONListAndValidates(t *testing.T) {
	dir := t.TempDir()
	def := `{"checks":[{"id":"json-check","severity":"low","path":"/x","matchers":[{"type":"status","value":204}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "c.json"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	checks, err := loadCustomChecks([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].ID != "json-check" {
		t.Errorf("checks = %+v", checks)
	}
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "bad.yaml"), []byte("id: bad id\nseverity: high\npath: /\nmatchers:\n  - type: status\n    value: 200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCustomChecks([]string{bad}); err == nil {
		t.Error("invalid check id should fail loading")
	}
}

func TestDirBustAndParamFuzzUseExtraWordlists(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/custompath":
			_, _ = w.Write([]byte("custom content"))
		case r.URL.Path == "/" && r.URL.Query().Get("xcustom") == "falxprobe":
			_, _ = w.Write([]byte("<html>custom param response</html>"))
		case r.URL.Path == "/":
			_, _ = w.Write([]byte("<html>home</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := sources.WithEnv(context.Background(), sources.Env{DirWordlist: []string{"/custompath"}, ParamWordlist: []string{"xcustom"}})
	d := NewDirBust()
	d.Client = srv.Client()
	s := &recSink{}
	if err := d.Collect(ctx, graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/custompath") {
		t.Errorf("expected custom wordlist path, entities=%+v", s.entities)
	}
	p := NewParamFuzz()
	p.Client = srv.Client()
	ps := &recSink{}
	if err := p.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, ps); err != nil {
		t.Fatal(err)
	}
	if !ps.hasFact("finding", "low hidden-parameter xcustom") {
		t.Errorf("expected custom param finding, facts=%+v", ps.facts)
	}
}
