package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestExtractPageRefsKeepsSameHostWebURLs(t *testing.T) {
	base, _ := parseWebURL("https://example.com/app/index.html")
	body := []byte(`<html><body>
		<a href="/about">About</a>
		<a href="users.php?artist=1&view=full#top">User</a>
		<a href="//example.com/protocol-relative">PR</a>
		<a href="https://other.test/external">External</a>
		<a href="mailto:ops@example.com">Mail</a>
		<a href="javascript:void(0)">JS</a>
		<script src="/static/app.js"></script>
		<script data-main="js/main" src="/require.js"></script>
		<form action="/login?next=/home"><input name="user"></form>
	</body></html>`)
	refs := extractPageRefs(body, base)
	want := map[string]bool{
		"https://example.com/about":                            true,
		"https://example.com/app/users.php?artist=1&view=full": true,
		"https://example.com/protocol-relative":                true,
		"https://example.com/static/app.js":                    true,
		"https://example.com/app/js/main.js":                   true,
		"https://example.com/require.js":                       true,
		"https://example.com/login?next=/home":                 true,
	}
	if len(refs) != len(want) {
		t.Fatalf("refs = %v, want %v", refs, want)
	}
	for _, r := range refs {
		if !want[r] {
			t.Errorf("unexpected ref %q", r)
		}
	}
}

func TestWebCrawlEmitsSameHostLinksAndParameters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<a href="/page.php?id=1">Page</a>` +
				`<a href="https://outside.example/x">Off-site</a>` +
				`<script src="/app.js"></script>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewWebCrawl()
	c.Client = srv.Client()
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/page.php?id=1") {
		t.Errorf("expected linked page URL, entities=%+v", s.entities)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/app.js") {
		t.Errorf("expected script URL, entities=%+v", s.entities)
	}
	if !s.hasEntity(graph.TypeParameter, "id@query") {
		t.Errorf("expected query parameter entity, entities=%+v", s.entities)
	}
	for _, e := range s.entities {
		if strings.Contains(e.key, "outside.example") {
			t.Errorf("off-host link must not be emitted: %+v", e)
		}
	}
}

func TestWebCrawlMaterialisesGetFormParameters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>
			<form method="GET" action="/search">
				<input name="q" value="hello"><input type="hidden" name="csrf" value="tok">
				<input type="submit" name="go" value="Search">
			</form>
			<form method="POST" action="/update"><input name="setting"></form>
			<form action="/lookup"><select name="kind"></select><textarea name="note"></textarea>
				<button type="submit" name="run" value="go">Look up</button></form>
			<form method="GET" action="/account/password">
				<input type="password" name="password_new"><input type="password" name="password_conf">
				<input type="submit" name="Change" value="Change">
			</form>
			<form method="GET" action="/items"><input name="id">
				<input type="submit" name="action" value="Delete"></form>
		</body></html>`))
	}))
	defer srv.Close()
	c := NewWebCrawl()
	c.Client = srv.Client()
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		srv.URL + "/search?csrf=tok&go=Search&q=hello",
		srv.URL + "/lookup?kind=1&note=1&run=go",
	} {
		if !s.hasEntity(graph.TypeURL, want) {
			t.Errorf("expected GET form URL %s, entities=%+v", want, s.entities)
		}
	}
	for _, e := range s.entities {
		if e.t != graph.TypeURL {
			continue
		}
		if strings.Contains(e.key, "/update?") || strings.Contains(e.key, "/account/password?") ||
			(strings.Contains(e.key, "/items?") && strings.Contains(e.key, "action=")) {
			t.Errorf("POST or state-changing form must not be materialised: %+v", e)
		}
	}
}

func TestWebCrawlSkipsNonHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`var link = '<a href="/secret">x</a>';`))
	}))
	defer srv.Close()
	c := NewWebCrawl()
	c.Client = srv.Client()
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/app.js"}, s); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.entities {
		if e.t == graph.TypeURL && e.key != srv.URL+"/app.js" {
			t.Errorf("non-HTML body should not yield links: %+v", s.entities)
		}
	}
}
