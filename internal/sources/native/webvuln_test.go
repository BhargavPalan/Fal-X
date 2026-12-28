package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/lab"
)

// labSink records findings per entity key so a benchmark can attribute each
// detection to the page or host that produced it.
type labSink struct {
	keys     map[graph.Ref]string
	next     graph.Ref
	findings map[string][]string
}

func newLabSink() *labSink {
	return &labSink{keys: map[graph.Ref]string{}, findings: map[string][]string{}}
}

func (s *labSink) Entity(t graph.EntityType, key, _ string) graph.Ref {
	s.next++
	r := s.next
	s.keys[r] = string(t) + "|" + key
	return r
}

func (s *labSink) Fact(on graph.Ref, key, value string, _ float64) {
	if key == "finding" {
		s.findings[s.keys[on]] = append(s.findings[s.keys[on]], value)
	}
}

func (s *labSink) Edge(_, _ graph.Ref, _ graph.EdgeType, _ float64) {}

func noRedirectClient(srv *httptest.Server) *http.Client {
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// templateClass maps the second token of a finding value to the lab bug class.
func templateClass(value string) (class, detail string) {
	fields := strings.Fields(value)
	if len(fields) < 2 {
		return "", ""
	}
	tmpl := fields[1]
	if i := strings.IndexByte(tmpl, ':'); i >= 0 {
		tmpl = tmpl[:i]
	}
	if len(fields) > 2 {
		detail = fields[2]
	}
	switch tmpl {
	case "reflected-xss":
		return lab.ClassXSS, detail
	case "sql-injection":
		return lab.ClassSQLI, detail
	case "open-redirect":
		return lab.ClassOpenRedirect, detail
	case "path-traversal":
		return lab.ClassTraversal, detail
	case "csrf-missing-token":
		return lab.ClassCSRF, detail
	case "exposed-debug-endpoint":
		return lab.ClassDebug, detail
	case "exposed-admin-interface", "exposed-admin-console", "exposed-tomcat-manager":
		return lab.ClassAdmin, detail
	case "exposed-directory-listing":
		return lab.ClassDirectoryListing, detail
	}
	return "", detail
}

// TestVulnLabRecallPrecision runs the active checks against the intentionally
// vulnerable local lab and measures recall and precision per bug class. Both must
// be 100%: every planted bug found, and no detection on a safe control.
func TestVulnLabRecallPrecision(t *testing.T) {
	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	base := srv.URL
	ctx := context.Background()

	detected := map[string]map[string]bool{} // class -> path -> detected
	record := func(class, path string) {
		if class == "" {
			return
		}
		if detected[class] == nil {
			detected[class] = map[string]bool{}
		}
		detected[class][path] = true
	}

	// URL-level checks over planted pages and safe controls.
	wv := NewWebVuln()
	wv.Client = noRedirectClient(srv)
	for _, raw := range lab.URLs(base) {
		s := newLabSink()
		if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: raw}, s); err != nil {
			t.Fatalf("webvuln %s: %v", raw, err)
		}
		path := strings.TrimPrefix(raw, base)
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		for _, vals := range s.findings {
			for _, v := range vals {
				class, _ := templateClass(v)
				if class == "" {
					t.Errorf("unclassified finding on %s: %q", path, v)
					continue
				}
				record(class, path)
			}
		}
	}

	// Host-level admin/debug checks on the vulnerable lab and a clean app.
	host := strings.TrimPrefix(base, "http://")
	wa := NewWebAdmin()
	wa.Client = noRedirectClient(srv)
	hs := newLabSink()
	if err := wa.Collect(ctx, graph.Entity{Type: graph.TypeHost, Key: host}, hs); err != nil {
		t.Fatalf("webadmin: %v", err)
	}
	for _, vals := range hs.findings {
		for _, v := range vals {
			class, detail := templateClass(v)
			if class == "" {
				t.Errorf("unclassified host finding: %q", v)
				continue
			}
			record(class, detail)
		}
	}

	dl := NewDirectoryListing()
	dl.Client = noRedirectClient(srv)
	ds := newLabSink()
	if err := dl.Collect(ctx, graph.Entity{Type: graph.TypeHost, Key: host}, ds); err != nil {
		t.Fatalf("dirlisting: %v", err)
	}
	for _, vals := range ds.findings {
		for _, v := range vals {
			class, detail := templateClass(v)
			if class == "" {
				t.Errorf("unclassified directory finding: %q", v)
				continue
			}
			record(class, detail)
		}
	}

	cleanSrv := httptest.NewServer(lab.CleanHandler())
	defer cleanSrv.Close()
	cleanHost := strings.TrimPrefix(cleanSrv.URL, "http://")
	for name, probe := range map[string]func(context.Context, graph.Entity, *labSink) error{
		"webadmin": func(ctx context.Context, e graph.Entity, s *labSink) error {
			x := NewWebAdmin()
			x.Client = noRedirectClient(cleanSrv)
			return x.Collect(ctx, e, s)
		},
		"dirlisting": func(ctx context.Context, e graph.Entity, s *labSink) error {
			x := NewDirectoryListing()
			x.Client = noRedirectClient(cleanSrv)
			return x.Collect(ctx, e, s)
		},
	} {
		cs := newLabSink()
		if err := probe(ctx, graph.Entity{Type: graph.TypeHost, Key: cleanHost}, cs); err != nil {
			t.Fatalf("clean %s: %v", name, err)
		}
		for key, vals := range cs.findings {
			for _, v := range vals {
				t.Errorf("false positive on clean host %s (%s): %q", key, name, v)
			}
		}
	}

	planted := map[string]map[string]bool{}
	for _, b := range lab.Planted() {
		if planted[b.Class] == nil {
			planted[b.Class] = map[string]bool{}
		}
		planted[b.Class][b.Path] = true
	}
	classes := []string{lab.ClassXSS, lab.ClassSQLI, lab.ClassOpenRedirect, lab.ClassTraversal, lab.ClassCSRF, lab.ClassDebug, lab.ClassAdmin, lab.ClassDirectoryListing}
	for _, class := range classes {
		tp := 0
		for path := range planted[class] {
			if detected[class][path] {
				tp++
			}
		}
		recall := float64(tp) / float64(len(planted[class]))
		precision := 1.0
		if n := len(detected[class]); n > 0 {
			precision = float64(tp) / float64(n)
		}
		t.Logf("%-14s recall=%.0f%% precision=%.0f%% (found %d of %d planted, %d detected)",
			class, recall*100, precision*100, tp, len(planted[class]), len(detected[class]))
		if recall != 1 {
			t.Errorf("%s recall = %.2f, want 1.0: missed %v", class, recall, missing(planted[class], detected[class]))
		}
		if precision != 1 {
			t.Errorf("%s precision = %.2f, want 1.0: extra detections %v", class, precision, extra(planted[class], detected[class]))
		}
	}
}

func missing(planted, detected map[string]bool) []string {
	var out []string
	for p := range planted {
		if !detected[p] {
			out = append(out, p)
		}
	}
	return out
}

func extra(planted, detected map[string]bool) []string {
	var out []string
	for p := range detected {
		if !planted[p] {
			out = append(out, p)
		}
	}
	return out
}

func TestWebAdminProbesServiceAddressOnNonstandardPort(t *testing.T) {
	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	svc := strings.TrimPrefix(srv.URL, "http://")
	wa := NewWebAdmin()
	wa.Client = noRedirectClient(srv)
	s := newLabSink()
	if err := wa.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: svc}, s); err != nil {
		t.Fatalf("webadmin on service: %v", err)
	}
	foundDebug, foundAdmin := false, false
	for _, vals := range s.findings {
		for _, v := range vals {
			if strings.Contains(v, "exposed-debug-endpoint") {
				foundDebug = true
			}
			if strings.Contains(v, "exposed-admin-interface") {
				foundAdmin = true
			}
		}
	}
	if !foundDebug || !foundAdmin {
		t.Errorf("expected debug and admin findings on service %s, findings=%+v", svc, s.findings)
	}
	for key := range s.findings {
		if !strings.Contains(key, "service|") {
			t.Errorf("findings should attach to the service entity, got key %q", key)
		}
	}
}

func TestWebAdminDetectsClientRenderedLoginByTitle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Rent-To-Go Admin Panel</title></head><body><div id="root"></div></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	wa := NewWebAdmin()
	wa.Client = noRedirectClient(srv)
	s := newLabSink()
	if err := wa.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: strings.TrimPrefix(srv.URL, "http://")}, s); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, vals := range s.findings {
		for _, v := range vals {
			if strings.Contains(v, "exposed-admin-interface /login") {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("expected client-rendered login panel finding, findings=%+v", s.findings)
	}
}

func TestWebVulnProbesSafePostFormsAndSkipsSensitiveOnes(t *testing.T) {
	sensitiveHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><body>
				<form method="post" action="/exec">
					<input type="hidden" name="csrf_token" value="tok">
					<input name="ip"><button type="submit" name="run" value="go">Run</button>
				</form>
				<form method="post" action="/account/password">
					<input type="password" name="password_new"><input type="submit" name="Change" value="Change">
				</form>
				<form method="post" action="/items/delete"><input name="id"><input type="submit" value="Delete"></form>
			</body></html>`))
		case "/exec":
			_ = r.ParseForm()
			if r.FormValue("csrf_token") != "tok" || r.FormValue("run") != "go" {
				http.Error(w, "missing companion fields", http.StatusBadRequest)
				return
			}
			v := r.FormValue("ip")
			switch {
			case strings.Contains(v, xssMarker):
				_, _ = w.Write([]byte("<html><body>" + v + "</body></html>")) //nolint:gosec // intentionally reflected XSS fixture
			case strings.Contains(v, "'"):
				http.Error(w, "Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax", http.StatusInternalServerError)
			case strings.Contains(v, "echo falx"):
				_, _ = w.Write([]byte("falx \ncmd\n"))
			default:
				_, _ = w.Write([]byte("<html><body>ok</body></html>"))
			}
		case "/account/password", "/items/delete":
			sensitiveHits++
			_, _ = w.Write([]byte("changed"))
		case "/fetch":
			if target := r.URL.Query().Get("webhook"); target != "" {
				if resp, err := testGet(r.Context(), target); err == nil { //nolint:gosec // test fixture deliberately fetches the callback URL
					_ = resp.Body.Close()
				}
			}
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	wv := NewWebVuln()
	wv.Client = noRedirectClient(srv)
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"high reflected-xss ip",
		"high sql-injection ip",
		"high os-command-injection ip",
	} {
		if !s.hasFact("finding", want) {
			t.Errorf("expected POST finding %q, facts=%+v", want, s.facts)
		}
	}
	if sensitiveHits != 0 {
		t.Errorf("sensitive forms must not be submitted, got %d requests", sensitiveHits)
	}

	s = &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/fetch?webhook="}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high ssrf webhook") {
		t.Errorf("expected SSRF callback finding, facts=%+v", s.facts)
	}
}

func TestWebAdminFindsContextPathActuator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/WebGoat/actuator" {
			_, _ = w.Write([]byte(`{"_links":{"self":{"href":"/WebGoat/actuator"}}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	wa := NewWebAdmin()
	wa.Client = noRedirectClient(srv)
	s := &recSink{}
	ent := graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/WebGoat/start.mvc"}
	if err := wa.Collect(context.Background(), ent, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium exposed-spring-actuator /actuator") {
		t.Errorf("expected context-path actuator finding, facts=%+v", s.facts)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/WebGoat/actuator") {
		t.Errorf("expected actuator URL entity, entities=%+v", s.entities)
	}
}

func TestWebVulnHandlesErrorBaselineAndSubmitCompanion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/redirect":
			if q.Get("redirect") == "" {
				http.Error(w, "missing redirect", http.StatusInternalServerError)
				return
			}
			http.Redirect(w, r, q.Get("redirect"), http.StatusFound) //nolint:gosec // intentionally open redirect fixture
		case "/sqli":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if !q.Has("Submit") {
				_, _ = w.Write([]byte("<html><body>search</body></html>"))
				return
			}
			if strings.Contains(q.Get("id"), "'") {
				http.Error(w, "Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("<html><body>search</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	wv := NewWebVuln()
	wv.Client = noRedirectClient(srv)

	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/redirect?redirect="}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium open-redirect redirect") {
		t.Errorf("expected open redirect despite 500 baseline, facts=%+v", s.facts)
	}

	s = &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/sqli?id=&Submit="}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high sql-injection id") {
		t.Errorf("expected SQLi with submit companion, facts=%+v", s.facts)
	}
}

func TestWebVulnParsesJSON(t *testing.T) {
	// Guard against accidental drift in the benchmark's finding shape: the value
	// must remain "<severity> <template> [detail]" so prioritisation parses it.
	if c, _ := templateClass("high sql-injection id"); c != lab.ClassSQLI {
		t.Errorf("templateClass(sql-injection) = %q", c)
	}
}
