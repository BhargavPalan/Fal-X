package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestBrowserCDPManual(t *testing.T) {
	if testing.Short() {
		t.Skip("manual chrome test")
	}
	if _, ok := findChromeBinary(); !ok {
		t.Skip("chrome/chromium not installed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div id="app"></div><script>
localStorage.setItem('auth_token','eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst');
var q = new URLSearchParams(location.search).get('q');
if (q) document.getElementById('app').innerHTML = q;
fetch('/api/orders?id=7').then(function(r){return r.text()});
</script></body></html>`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	s := &recSink{}
	b := NewBrowser()
	ins, err := b.inspectCDP(ctx, srv.URL+"/?q=hello")
	t.Logf("inspect ins=%+v err=%v", ins, err)
	ins2, err := b.inspectCDP(ctx, srv.URL+"/?q="+url.QueryEscape(domXSSMarker))
	if ins2 == nil {
		t.Logf("inspect2 nil err=%v", err)
	} else {
		t.Logf("inspect2 alerts=%v html=%s err=%v", ins2.Alerts, ins2.HTML, err)
	}
	if err := b.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/?q=hello"}, s); err != nil {
		t.Fatal(err)
	}
	for _, f := range s.facts {
		t.Logf("%s: %s", f.key, f.value)
	}
	if !s.hasFact("finding", "high dom-xss q") {
		t.Errorf("missing dom xss")
	}
	foundStorage := false
	for _, f := range s.facts {
		if f.key == "finding" && strings.Contains(f.value, "browser-storage-secret") {
			foundStorage = true
		}
	}
	if !foundStorage {
		t.Errorf("missing browser storage secret")
	}
}
