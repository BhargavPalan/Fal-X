package native

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// WebVuln runs a small, bounded set of active web checks against a discovered
// URL: reflected cross-site scripting, error-based SQL injection, open redirect,
// path traversal and missing CSRF tokens on state-changing forms. It never
// follows redirects or submits forms, so a check cannot leave the scoped host or
// change state. It is heavy and runs only in full mode with an explicit scope.
type WebVuln struct {
	Client Doer
}

// NewWebVuln returns the active checker with a redirect-free probe client.
func NewWebVuln() *WebVuln {
	c := newProbeClient(10 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &WebVuln{Client: c}
}

// Capability marks the checks active, heavy and consuming a URL.
func (w *WebVuln) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/webvuln",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     4,
	}
}

// Available is always true; it uses the standard library.
func (w *WebVuln) Available(sources.Env) bool { return true }

const (
	// maxVulnParams bounds how many query parameters are tested on one URL.
	maxVulnParams = 6
	// maxVulnBody bounds the response read for a signature check.
	maxVulnBody = 512 << 10
	// xssMarker is a harmless executable payload; finding it unescaped in the
	// response confirms the input is reflected into an active HTML context.
	xssMarker = `falx92"><svg/onload=alert(1)>`
	// redirectProbe is a reserved .example host; redirects are never followed, so
	// nothing is ever sent to it.
	redirectProbe = "https://falx-open-redirect.example/landing"
)

var (
	// redirectParams are query parameter names conventionally used for a return URL.
	redirectParams = map[string]bool{
		"next": true, "url": true, "uri": true, "redirect": true, "redirect_uri": true,
		"redirect_url": true, "redirecturl": true, "return": true, "returnurl": true,
		"return_url": true, "returnto": true, "return_to": true, "goto": true,
		"target": true, "dest": true, "destination": true, "continue": true,
		"callback": true, "service": true, "forward": true, "link": true,
		"view": true, "redir": true,
	}
	// traversalParams are query parameter names commonly backed by a file or path.
	traversalParams = map[string]bool{
		"file": true, "filename": true, "filepath": true, "file_path": true,
		"path": true, "page": true, "template": true, "templatedir": true,
		"doc": true, "document": true, "download": true, "dir": true,
		"folder": true, "include": true, "load": true, "image": true, "img": true,
		"src": true, "resource": true, "asset": true, "read": true, "layout": true,
		"theme": true, "lang": true, "locale": true,
	}
	// sqliErrors are database error strings that indicate a quoted parameter was
	// interpreted by the database. They are deliberately specific so a benign page
	// mentioning SQL concepts does not trigger a finding.
	sqliErrors = []string{
		"you have an error in your sql syntax",
		"warning: mysql",
		"mysqli_sql_exception",
		"unclosed quotation mark after the character string",
		"quoted string not properly terminated",
		"sqlstate[",
		"syntax error at or near",
		"pg::syntaxerror",
		"psql: error",
		"ora-01756",
		"ora-00933",
		"ora-00942",
		"sqlite/jdbcdriver",
		"microsoft ole db provider for odbc drivers",
		"odbc sql server driver",
		"npgsql.postgresexception",
	}
	// traversalResponseSignatures confirm a file read, not merely an error page.
	traversalResponseSignatures = []string{
		"root:x:0:0:", "root:*:0:0:",
		"[fonts]", "for 16-bit app support",
	}
	htmlFormRe  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	htmlInputRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	csrfNameRe  = regexp.MustCompile(`(?i)(csrf|xsrf|token|nonce|authenticity|requestverification)`)
	metaRefresh = regexp.MustCompile(`(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*>`)
	loginPathRe = regexp.MustCompile(`(?i)(login|log-in|signin|sign-in|sign_in|logout|signout|sign-out|auth|search)`)
)

// Collect runs the parameter and form checks on one URL. Each check sends a
// bounded number of requests, compares against a baseline response and only
// records a confirmed hit.
func (w *WebVuln) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	baseBody, baseStatus, baseType, ok := w.get(ctx, in.Key)
	if !ok || baseStatus < 200 || baseStatus >= 400 {
		return nil
	}
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)

	// Forms are only parsed from an HTML response.
	if isHTML(baseType) {
		for _, f := range missingCSRFForms(baseBody, u) {
			sink.Fact(self, "finding", "medium csrf-missing-token "+f, 0.7)
			sink.Fact(self, "exposure", "csrf_missing_token", 0.7)
		}
	}

	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	names := make([]string, 0, len(q))
	for name := range q {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > maxVulnParams {
		names = names[:maxVulnParams]
	}
	for _, name := range names {
		if w.checkXSS(ctx, u, name, baseBody, baseType, sink, self) {
			break // one finding per class per URL is enough
		}
	}
	for _, name := range names {
		if w.checkSQLi(ctx, u, name, baseBody, sink, self) {
			break
		}
	}
	for _, name := range names {
		if w.checkRedirect(ctx, u, name, sink, self) {
			break
		}
	}
	for _, name := range names {
		if traversalParams[strings.ToLower(name)] && w.checkTraversal(ctx, u, name, sink, self) {
			break
		}
	}
	return nil
}

func (w *WebVuln) get(ctx context.Context, rawURL string) ([]byte, int, string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, "", false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), true
}

func (w *WebVuln) getHeaders(ctx context.Context, rawURL string) ([]byte, int, http.Header, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0, nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return body, resp.StatusCode, resp.Header, true
}

// withParam returns u with parameter name set to value and the others cleared,
// so the probe changes exactly one input.
func withParam(u *url.URL, name, value string) string {
	next := *u
	q := url.Values{}
	q.Set(name, value)
	next.RawQuery = q.Encode()
	return next.String()
}

func isHTML(contentType string) bool {
	return strings.Contains(contentType, "html") || strings.Contains(contentType, "xhtml")
}

func (w *WebVuln) checkXSS(ctx context.Context, u *url.URL, name string, baseBody []byte, baseType string, sink sources.Sink, self graph.Ref) bool {
	body, status, ct, ok := w.get(ctx, withParam(u, name, xssMarker))
	if !ok || status < 200 || status >= 400 {
		return false
	}
	if ct != "" && !isHTML(ct) && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "xml") {
		return false
	}
	// The exact payload must appear unescaped, and it must not have been present in
	// the baseline page (which would mean the page echoes a static template).
	if strings.Contains(string(body), xssMarker) && !strings.Contains(string(baseBody), xssMarker) {
		sink.Fact(self, "finding", "high reflected-xss "+name, 0.85)
		sink.Fact(self, "exposure", "reflected_xss", 0.85)
		return true
	}
	return false
}

func (w *WebVuln) checkSQLi(ctx context.Context, u *url.URL, name string, baseBody []byte, sink sources.Sink, self graph.Ref) bool {
	body, _, _, ok := w.get(ctx, withParam(u, name, "falx'"))
	if !ok {
		return false
	}
	lowerBase := strings.ToLower(string(baseBody))
	lowerBody := strings.ToLower(string(body))
	for _, sig := range sqliErrors {
		if strings.Contains(lowerBody, sig) && !strings.Contains(lowerBase, sig) {
			sink.Fact(self, "finding", "high sql-injection "+name, 0.85)
			sink.Fact(self, "exposure", "sql_injection", 0.85)
			return true
		}
	}
	return false
}

func (w *WebVuln) checkRedirect(ctx context.Context, u *url.URL, name string, sink sources.Sink, self graph.Ref) bool {
	if !redirectParams[strings.ToLower(name)] {
		return false
	}
	body, status, hdr, ok := w.getHeaders(ctx, withParam(u, name, redirectProbe))
	if !ok {
		return false
	}
	// A 3xx whose Location points at the attacker-controlled host is a confirmed
	// open redirect. Relative locations stay silent.
	if status >= 300 && status < 400 {
		if loc := strings.TrimSpace(hdr.Get("Location")); pointsToProbeHost(loc) {
			sink.Fact(self, "finding", "medium open-redirect "+name, 0.85)
			sink.Fact(self, "exposure", "open_redirect", 0.85)
			return true
		}
	}
	// A meta refresh to the probe host is the scriptless equivalent.
	if tag := metaRefresh.FindString(string(body)); tag != "" && strings.Contains(tag, "falx-open-redirect.example") {
		sink.Fact(self, "finding", "medium open-redirect "+name, 0.8)
		sink.Fact(self, "exposure", "open_redirect", 0.8)
		return true
	}
	return false
}

func pointsToProbeHost(loc string) bool {
	if loc == "" {
		return false
	}
	if strings.HasPrefix(loc, "//") {
		loc = "https:" + loc
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), "falx-open-redirect.example")
}

func (w *WebVuln) checkTraversal(ctx context.Context, u *url.URL, name string, sink sources.Sink, self graph.Ref) bool {
	payloads := []string{
		"../../../../../../etc/passwd",
		"..\\..\\..\\..\\..\\..\\windows\\win.ini",
		"....//....//....//....//etc/passwd",
	}
	for _, payload := range payloads {
		body, status, _, ok := w.get(ctx, withParam(u, name, payload))
		if !ok || status >= 500 || status == 0 {
			continue
		}
		for _, sig := range traversalResponseSignatures {
			if strings.Contains(string(body), sig) {
				sink.Fact(self, "finding", "high path-traversal "+name, 0.85)
				sink.Fact(self, "exposure", "path_traversal", 0.85)
				return true
			}
		}
	}
	return false
}

// missingCSRFForms returns the action paths of POST forms in the page that carry
// no hidden anti-CSRF token. Login, logout, auth and search forms are skipped
// because they do not represent a state change an attacker could forge here.
func missingCSRFForms(body []byte, page *url.URL) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range htmlFormRe.FindAllSubmatch(body, -1) {
		attrs, inner := string(m[1]), m[2]
		method := strings.ToLower(htmlAttr(attrs, "method"))
		if method != "post" {
			continue
		}
		action := strings.TrimSpace(htmlAttr(attrs, "action"))
		if action == "" {
			action = page.Path
		}
		if loginPathRe.MatchString(action) {
			continue
		}
		hasToken := false
		hasField := false
		for _, input := range htmlInputRe.FindAllString(string(inner), -1) {
			typ := strings.ToLower(htmlAttr(input, "type"))
			name := htmlAttr(input, "name")
			id := htmlAttr(input, "id")
			if typ == "hidden" && (csrfNameRe.MatchString(name) || csrfNameRe.MatchString(id)) {
				hasToken = true
				break
			}
			if typ != "submit" && typ != "button" && typ != "image" && typ != "reset" && (name != "" || refAttr(input) != "") {
				hasField = true
			}
		}
		if hasToken || !hasField {
			continue
		}
		path := action
		if ref, err := url.Parse(action); err == nil {
			resolved := page.ResolveReference(ref)
			path = resolved.EscapedPath()
			if path == "" {
				path = "/"
			}
		} else {
			path = "/"
		}
		path = strings.ReplaceAll(path, " ", "_")
		if seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	return out
}

// refAttr returns the src attribute of an input (for image submit buttons).
func refAttr(tag string) string { return htmlAttr(tag, "src") }

// htmlAttr extracts an HTML attribute value from one tag, quoted or unquoted.
func htmlAttr(tag, name string) string {
	re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}
