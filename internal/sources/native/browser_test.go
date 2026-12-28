package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestBrowserDetectsDOMXSSOnlyWhenRawResponseIsClean(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "falxdom") {
			// Simulate a client-side sink: raw HTML never contains the payload.
			_, _ = w.Write([]byte(`<html><body><div id="app"></div><script>
				document.getElementById("app").innerHTML = new URLSearchParams(location.search).get("q");
			</script></body></html>`))
			return
		}
		_, _ = w.Write([]byte("<html><body>home</body></html>"))
	}))
	defer srv.Close()

	dom := `<html><body><div id="app">` + domXSSMarker + `</div></body></html>`
	b := &Browser{Runner: func(_ context.Context, args []string) ([]byte, error) {
		if len(args) == 0 || args[len(args)-1] == "" {
			t.Errorf("missing URL arg")
		}
		return []byte(dom), nil
	}}
	s := &recSink{}
	if err := b.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/?q=hello"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high dom-xss q") || !s.hasFact("exposure", "dom_xss") {
		t.Errorf("expected DOM XSS finding, facts=%+v", s.facts)
	}

	// A server-side reflected page must not be reported as DOM XSS by this source.
	reflectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>" + r.URL.Query().Get("q") + "</body></html>")) //nolint:gosec // intentionally reflected fixture
	}))
	defer reflectSrv.Close()
	s2 := &recSink{}
	if err := b.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: reflectSrv.URL + "/?q=hello"}, s2); err != nil {
		t.Fatal(err)
	}
	for _, f := range s2.facts {
		if f.key == "finding" && strings.Contains(f.value, "dom-xss") {
			t.Errorf("reflected server-side XSS must be left to the HTTP checker: %+v", f)
		}
	}
}
