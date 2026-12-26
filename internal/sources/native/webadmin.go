package native

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// adminProbe is one admin or debug endpoint and the content evidence that
// confirms it is really exposed. Signatures are matched in the body, so a soft
// 404 or a generic error page cannot trigger a finding.
type adminProbe struct {
	path    string
	class   string
	finding string // severity-first value, optionally with an endpoint token
	allOf   []string
	confirm func(body []byte) bool
}

// adminProbes are the admin and debug surfaces worth a read-only GET on a host.
// Each either requires specific body strings or, for a generic admin login page,
// a password field, so positive hits are specific to the software.
var adminProbes = []adminProbe{
	// Login and admin panels come first: they are the highest-value exposure, and
	// probing them before debug paths reduces the chance a rate limiter or WAF
	// challenges the later requests before the login page is checked.
	{
		path:    "/login",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /login",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/signin",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /signin",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/admin/login",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /admin/login",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/auth/login",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /auth/login",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/administrator",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /administrator",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/admin",
		class:   "admin_interface",
		finding: "low exposed-admin-interface /admin",
		confirm: looksLikeLoginPage,
	},
	{
		path:    "/debug/pprof/",
		class:   "debug_endpoint",
		finding: "medium exposed-debug-endpoint /debug/pprof/",
		allOf:   []string{"Types of profiles available"},
	},
	{
		path:    "/debug/vars",
		class:   "debug_endpoint",
		finding: "medium exposed-debug-endpoint /debug/vars",
		allOf:   []string{`"cmdline"`, `"memstats"`},
	},
	{
		path:    "/actuator",
		class:   "spring_actuator",
		finding: "medium exposed-spring-actuator /actuator",
		allOf:   []string{`"_links"`, `"self"`},
	},
	{
		path:    "/server-info",
		class:   "exposed_server_info",
		finding: "medium exposed-server-info /server-info",
		allOf:   []string{"Apache Server Information"},
	},
	{
		path:    "/server-status",
		class:   "exposed_status",
		finding: "medium exposed-server-status /server-status",
		allOf:   []string{"Apache Server Status"},
	},
	{
		path:    "/console",
		class:   "admin_interface",
		finding: "medium exposed-admin-console /console",
		allOf:   []string{"Management Console"},
	},
	{
		path:    "/console",
		class:   "debug_endpoint",
		finding: "high exposed-werkzeug-console /console",
		allOf:   []string{"Interactive Console", "Werkzeug Debugger"},
	},
	{
		path:    "/manager/html",
		class:   "admin_interface",
		finding: "high exposed-tomcat-manager /manager/html",
		allOf:   []string{"Tomcat Web Application Manager"},
	},
	{
		path:    "/metrics",
		class:   "debug_endpoint",
		finding: "low exposed-metrics /metrics",
		allOf:   []string{"# HELP", "# TYPE"},
	},
	{
		path:    "/wp-login.php",
		class:   "admin_interface",
		finding: "medium exposed-wordpress-login /wp-login.php",
		allOf:   []string{"user_login", "user_pass"},
	},
}

// hasPasswordForm reports whether the page contains a password input, the
// content signature of a login panel.
func hasPasswordForm(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, `type="password"`) || strings.Contains(lower, `type='password'`)
}

var loginTitleRe = regexp.MustCompile(`(?is)<title[^>]*>([^<]*)</title>`)

// looksLikeLoginPage confirms a login or admin panel either by a password form
// or by a title naming an admin/login/panel page. The title fallback catches
// client-rendered panels (Next.js/React) whose HTML shell carries no form until
// JavaScript runs.
func looksLikeLoginPage(body []byte) bool {
	if hasPasswordForm(body) {
		return true
	}
	if m := loginTitleRe.FindSubmatch(body); m != nil {
		title := strings.ToLower(string(m[1]))
		for _, word := range []string{"admin", "login", "sign in", "signin", "dashboard", "control panel", "panel"} {
			if strings.Contains(title, word) {
				return true
			}
		}
	}
	return false
}

// WebAdmin probes a web host for exposed admin and debug endpoints. It is active
// and heavy, so it runs only in full mode with an explicit scope.
type WebAdmin struct {
	Client Doer

	mu   sync.Mutex
	seen map[string]bool
}

// NewWebAdmin returns the prober with a redirect-free probe client.
func NewWebAdmin() *WebAdmin {
	c := newProbeClient(10 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &WebAdmin{Client: c}
}

// Capability marks it active, heavy and consuming a host, service or URL. A URL
// adds its first path segment as an application context prefix.
func (a *WebAdmin) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/webadmin",
		Consumes: []graph.EntityType{graph.TypeHost, graph.TypeIP, graph.TypeService, graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding, graph.TypeURL},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (a *WebAdmin) Available(sources.Env) bool { return true }

// Collect probes each admin or debug path on the host's working scheme. For a
// URL input it probes under the application's first path segment (for example
// /WebGoat/actuator) so apps mounted on a context path are covered too.
func (a *WebAdmin) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if in.Type == graph.TypeURL {
		return a.collectContext(ctx, in, sink)
	}
	host := in.Key
	scheme := a.workingScheme(ctx, host)
	if scheme == "" {
		return nil
	}
	typ := in.Type
	if typ == "" {
		typ = graph.TypeHost
	}
	self := sink.Entity(typ, host, host)
	a.probeBase(ctx, scheme+"://"+host, self, sink)
	return nil
}

func (a *WebAdmin) probeBase(ctx context.Context, base string, self graph.Ref, sink sources.Sink) {
	for _, p := range adminProbes {
		body, status, ok := a.get(ctx, base+p.path)
		if !ok || status < 200 || status >= 300 {
			continue
		}
		if !p.matches(body) {
			continue
		}
		u := base + p.path
		sink.Entity(graph.TypeURL, u, u)
		sink.Fact(self, "finding", p.finding, 0.8)
		sink.Fact(self, "exposure", p.class, 0.8)
	}
}

func (a *WebAdmin) collectContext(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if in.SeedDistance > 1 {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	trimmed := strings.Trim(u.Path, "/")
	if trimmed == "" {
		return nil
	}
	first, _, _ := strings.Cut(trimmed, "/")
	if first == "" || staticPrefixes[strings.ToLower(first)] {
		return nil
	}
	base := u.Scheme + "://" + u.Host + "/" + first
	a.mu.Lock()
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[base] {
		a.mu.Unlock()
		return nil
	}
	a.seen[base] = true
	a.mu.Unlock()
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)
	a.probeBase(ctx, base, self, sink)
	return nil
}

var staticPrefixes = map[string]bool{
	"static": true, "assets": true, "css": true, "js": true, "images": true,
	"img": true, "fonts": true, "media": true, "favicon.ico": true, "robots.txt": true,
}

func (p adminProbe) matches(body []byte) bool {
	if p.confirm != nil {
		return p.confirm(body)
	}
	s := string(body)
	for _, want := range p.allOf {
		if !strings.Contains(s, want) {
			return false
		}
	}
	return len(p.allOf) > 0
}

// workingScheme returns the first scheme that answers with any HTTP response,
// preferring HTTPS.
func (a *WebAdmin) workingScheme(ctx context.Context, host string) string {
	for _, scheme := range []string{"https", "http"} {
		if _, status, ok := a.get(ctx, scheme+"://"+host+"/"); ok && status > 0 {
			return scheme
		}
	}
	return ""
}

func (a *WebAdmin) get(ctx context.Context, rawURL string) ([]byte, int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := a.Client.Do(req)
	if err != nil {
		return nil, 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return body, resp.StatusCode, true
}
