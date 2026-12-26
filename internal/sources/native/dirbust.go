package native

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// dirBustPaths are common application, API and operational paths worth finding
// without requiring an external wordlist tool.
var dirBustPaths = []string{
	"admin", "admin/", "login", "signin", "signup", "register", "dashboard",
	"console", "manager/", "phpmyadmin", "wp-admin/", "wp-login.php", "api",
	"api/", "api/v1", "api/v2", "api/docs", "api/swagger", "swagger",
	"swagger-ui", "swagger.json", "openapi.json", "graphql", "graphiql",
	"backup/", "old/", "test/", "dev/", "staging/", "uploads/", "files/",
	"static/", "assets/", "health", "healthz", "status", "metrics", "debug/",
	"actuator/", "actuator/health", "server-status", "crossdomain.xml",
	"clientaccesspolicy.xml", "manifest.json", "asset-manifest.json",
	"robots.txt", "sitemap.xml",
}

// DirBust performs lightweight content discovery on a web target. It probes a
// compact built-in set of application and API paths, ignores soft-404 responses
// that merely replay the baseline page, and emits each genuinely different URL
// it finds so the crawler, JS analysis, web checks and matcher can inspect it.
// It is active and heavy, so it runs only in full mode.
type DirBust struct {
	Client Doer
}

// NewDirBust returns the discovery prober with a redirect-free client.
func NewDirBust() *DirBust {
	c := newProbeClient(8 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &DirBust{Client: c}
}

// Capability marks it active, heavy and consuming a web target.
func (d *DirBust) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/dirbust",
		Consumes: []graph.EntityType{graph.TypeHost, graph.TypeIP, graph.TypeService},
		Produces: []graph.EntityType{graph.TypeURL},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (d *DirBust) Available(sources.Env) bool { return true }

// Collect probes the built-in path list on the target's working scheme.
func (d *DirBust) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host := in.Key
	for _, scheme := range []string{"https://", "http://"} {
		base := scheme + host
		rootStatus, rootBody, ok := d.get(ctx, base+"/")
		if !ok || rootStatus == 0 {
			continue
		}
		// Baseline a random missing path so a catch-all SPA or soft-404 server
		// does not turn every probe into a discovered URL.
		_, missBody, missOK := d.get(ctx, base+"/falx-nonexistent-6e4b2a1c")
		for _, p := range dirBustPaths {
			u := base + "/" + p
			status, body, ok := d.get(ctx, u)
			if !ok || status == 0 || status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
				continue
			}
			if status == http.StatusOK || status == http.StatusUnauthorized || status == http.StatusForbidden {
				if status == http.StatusOK && missesLike(missOK, body, missBody, rootBody) {
					continue
				}
				sink.Entity(graph.TypeURL, u, u)
			}
		}
		return nil
	}
	return nil
}

func (d *DirBust) get(ctx context.Context, rawURL string) (int, []byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := d.Client.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, true
}

// missesLike reports whether a 200 response looks like the soft-404 baseline:
// identical to the missing path (or, when the miss returned a non-200, identical
// to the site root catch-all).
func missesLike(missOK bool, body, missBody, rootBody []byte) bool {
	if missOK {
		return bytes.Equal(body, missBody)
	}
	return len(rootBody) > 0 && bytes.Equal(body, rootBody)
}
