package native

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// dirBustPaths are common application, API and operational paths worth finding
// without requiring an external wordlist tool.
var dirBustPaths = []string{
	"admin", "admin/", "admin/login", "admin/index.php", "administrator/",
	"login", "signin", "sign-in", "signup", "register", "dashboard", "console",
	"manager/", "manager/html", "phpmyadmin", "phpmyadmin/", "wp-admin/",
	"wp-login.php", "wp-content/", "wp-json/", "user/", "users/", "account/",
	"profile/", "settings/", "api", "api/", "api/v1", "api/v2", "api/v3",
	"api/docs", "api/swagger", "api/swagger.json", "api/openapi.json",
	"api/users", "api/login", "api/health", "api/debug", "v1", "v2",
	"swagger", "swagger/", "swagger-ui", "swagger-ui.html", "swagger.json",
	"openapi.json", "openapi.yaml", "api-docs", "v2/api-docs", "v3/api-docs",
	"graphql", "graphiql", "graphql/schema", "playground",
	"backup", "backup/", "backups/", "bak/", "old/", "old/backup/", "test/",
	"tests/", "dev/", "development/", "staging/", "stage/", "demo/", "tmp/",
	"uploads/", "upload/", "files/", "file/", "download/", "downloads/",
	"data/", "logs/", "private/", "internal/", "config/", "config", "settings",
	"index", "app", "server", "web", "database", "db", "static/", "assets/",
	"health", "healthz", "healthcheck", "ready", "readiness", "live", "liveness",
	"status", "info", "version", "metrics", "prometheus", "debug/", "debug",
	"debug/vars", "debug/pprof/", "trace", "env", "server-status", "server-info",
	"nginx_status", "phpinfo.php", "info.php", "test.php",
	"actuator", "actuator/", "actuator/health", "actuator/info",
	"actuator/env", "actuator/metrics", "actuator/mappings", "actuator/beans",
	"actuator/loggers", "actuator/heapdump", "actuator/threaddump",
	"jolokia/", "jmx-console/", "web-console/", "hawtio/",
	".git/HEAD", ".git/config", ".env", ".env.local", ".env.production",
	".svn/entries", ".hg/requires", ".DS_Store", "robots.txt", "sitemap.xml",
	"crossdomain.xml", "clientaccesspolicy.xml", "manifest.json",
	"asset-manifest.json", "service-worker.js", "sw.js", "security.txt",
	".well-known/security.txt", ".well-known/openid-configuration",
	".well-known/assetlinks.json", "sso", "oauth", "oauth2", "auth/login",
	"auth/register", "logout", "error", "404", "500", "readme.txt", "README.md",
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
		Produces: []graph.EntityType{graph.TypeURL, graph.TypeFinding},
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
		type discoveredBase struct {
			url  string
			path string
			body []byte
		}
		var bases []discoveredBase
		paths := dirBustPaths
		if extra := sources.EnvFromContext(ctx).DirWordlist; len(extra) > 0 {
			paths = append(append([]string{}, dirBustPaths...), extra...)
		}
		for _, p := range paths {
			p = strings.TrimPrefix(strings.TrimSpace(p), "/")
			if p == "" {
				continue
			}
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
				if status == http.StatusOK && len(bases) < 8 && !strings.HasSuffix(p, "/") && path.Ext(p) == "" {
					bases = append(bases, discoveredBase{url: base, path: "/" + p, body: body})
				}
			}
		}
		// Automatic backup-variant sweep for discovered extensionless endpoints:
		// /config -> /config.bak, /config~, /config.old, /config.save, /config.zip.
		for _, b := range bases {
			for _, suffix := range []string{".bak", ".old", ".save", "~", ".zip"} {
				variant := b.url + b.path + suffix
				status, body, ok := d.get(ctx, variant)
				if !ok || status != http.StatusOK || len(body) == 0 || bytes.Equal(body, b.body) {
					continue
				}
				if missesLike(missOK, body, missBody, rootBody) {
					continue
				}
				vue := sink.Entity(graph.TypeURL, variant, variant)
				recordWebFinding(sink, vue, "medium exposed-backup-file "+b.path+suffix, "exposed_backup",
					"GET "+variant+" returned a different 200 response than "+b.url+b.path,
					"curl -sSk '"+variant+"'", 0.75)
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
