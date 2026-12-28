package native

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// WebVuln runs a small, bounded set of active web checks against a discovered
// URL: reflected cross-site scripting, error-based SQL injection, open redirect,
// path traversal, missing CSRF tokens and safe POST form probes (XSS, SQLi and
// simple command injection). It never follows redirects, and state-changing or
// credential forms are skipped so probing cannot alter account or record state.
type WebVuln struct {
	Client Doer

	jwtMu   sync.Mutex
	jwtSeen map[string]bool

	extraMu   sync.Mutex
	extraSeen map[string]bool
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
	if sources.IsStaticAssetURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	baseBody, baseStatus, baseType, ok := w.get(ctx, in.Key)
	if !ok {
		return nil
	}
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)
	w.analyzeJWTs(ctx, baseBody, sink, self)
	w.checkDeserializationMarkers(in.Key, baseBody, sink, self)
	w.checkExcessiveDataExposure(in.Key, baseType, baseBody, baseStatus, sink, self)
	w.checkWSDL(ctx, u, sink, self)
	w.checkCacheDeception(ctx, u, baseBody, baseStatus, sink, self)
	// CL/TE ambiguity alone is indistinguishable from pipelining on a direct
	// server, so this high-risk probe is explicit opt-in only.
	if strings.TrimSpace(os.Getenv("FALX_SMUGGLING")) == "1" {
		w.checkRequestSmuggling(ctx, u, sink, self)
	}
	if baseStatus >= 200 && baseStatus < 300 {
		w.checkJWTTamper(ctx, u, baseBody, baseStatus, sink, self)
	}

	// Forms are only parsed from an HTML response.
	if isHTML(baseType) {
		for _, f := range missingCSRFForms(baseBody, u) {
			sink.Fact(self, "finding", "medium csrf-missing-token "+f, 0.7)
			sink.Fact(self, "exposure", "csrf_missing_token", 0.7)
		}
		w.probePostForms(ctx, u, baseBody, sink, self)
		w.checkDefaultCredentials(ctx, u, baseBody, sink, self)
		w.probeUploadForms(ctx, u, baseBody, sink, self)
	}
	w.probeJSONAuthInjection(ctx, u, sink, self)
	if baseStatus >= 200 && baseStatus < 300 {
		w.checkAuthBypass(ctx, u, baseBody, baseStatus, sink, self)
		w.checkIDOR(ctx, u, baseBody, baseStatus, sink, self)
	}
	w.checkXXE(ctx, u, baseBody, sink, self)
	if isHTML(baseType) && baseStatus >= 200 && baseStatus < 300 {
		w.checkHostHeaderInjection(ctx, u, sink, self)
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
	idorTried := 0
	for _, name := range names {
		if idorTried >= 2 {
			break
		}
		if idorParamRe.MatchString(name) {
			idorTried++
			if w.checkIDORQuery(ctx, u, name, baseBody, baseStatus, sink, self) {
				break
			}
		}
	}
	for _, name := range names {
		if w.checkXSS(ctx, u, name, baseBody, baseType, sink, self) {
			break // one finding per class per URL is enough
		}
	}
	sqliFound := false
	for _, name := range names {
		if w.checkSQLi(ctx, u, name, baseBody, sink, self) {
			sqliFound = true
			break
		}
	}
	if !sqliFound {
		blindTried := 0
		for _, name := range names {
			if blindTried >= 2 {
				break
			}
			if !blindSQLiParamRe.MatchString(name) {
				continue
			}
			blindTried++
			if w.checkBlindSQLi(ctx, u, name, sink, self) {
				sqliFound = true
				break
			}
		}
	}
	if !sqliFound {
		boolTried := 0
		for _, name := range names {
			if boolTried >= 2 {
				break
			}
			if !blindSQLiParamRe.MatchString(name) {
				continue
			}
			boolTried++
			if w.checkBooleanSQLi(ctx, u, name, sink, self) {
				break
			}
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
	for _, name := range names {
		if ssrfParams[strings.ToLower(name)] && w.checkSSRFGet(ctx, u, name, sink, self) {
			break
		}
	}
	for _, name := range names {
		if w.checkSSTI(ctx, u, name, baseBody, baseType, sink, self) {
			break
		}
	}
	for _, name := range names {
		if w.checkCRLF(ctx, u, name, sink, self) {
			break
		}
	}
	for _, name := range names {
		if cmdParamNames.MatchString(name) || cmdPathNames.MatchString(u.Path) {
			if w.checkBlindCommandGET(ctx, u, name, sink, self) {
				break
			}
		}
	}
	for _, name := range names {
		if rfiParams[strings.ToLower(name)] && w.checkRFI(ctx, u, name, sink, self) {
			break
		}
	}
	ldapTried := 0
	for _, name := range names {
		if ldapTried >= 2 {
			break
		}
		ldapTried++
		if w.checkLDAPXPath(ctx, u, name, sink, self) {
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

// withParam returns u with parameter name set to value. Other parameters keep
// their existing values so companion controls a form needs (for example a
// submit marker) stay present while the probed input changes.
func withParam(u *url.URL, name, value string) string {
	next := *u
	q := next.Query()
	for key, vals := range q {
		if key == name {
			continue
		}
		if len(vals) == 0 || vals[0] == "" {
			q.Set(key, "1")
		}
	}
	q.Set(name, value)
	next.RawQuery = q.Encode()
	return next.String()
}

func isHTML(contentType string) bool {
	return strings.Contains(contentType, "html") || strings.Contains(contentType, "xhtml")
}

// SQLiErrorSignature returns the first database error signature found in a
// response body, so verifiers and other packages can reuse the same list.
func SQLiErrorSignature(body []byte) string {
	lower := strings.ToLower(string(body))
	for _, sig := range sqliErrors {
		if strings.Contains(lower, sig) {
			return sig
		}
	}
	return ""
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
		probeURL := withParam(u, name, xssMarker)
		recordWebFinding(sink, self, "high reflected-xss "+name, "reflected_xss",
			"payload "+xssMarker+" was reflected unescaped in the response",
			"curl -sSk '"+probeURL+"'", 0.85)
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
			probeURL := withParam(u, name, "falx'")
			recordWebFinding(sink, self, "high sql-injection "+name, "sql_injection",
				"quoted parameter produced database error signature "+strconvQuote(sig),
				"curl -sSk '"+probeURL+"'", 0.85)
			return true
		}
	}
	return false
}

// strconvQuote quotes a short signature for readable evidence text.
func strconvQuote(s string) string { return `"` + s + `"` }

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
			probeURL := withParam(u, name, redirectProbe)
			recordWebFinding(sink, self, "medium open-redirect "+name, "open_redirect",
				"HTTP "+strconv.Itoa(status)+" Location: "+loc,
				"curl -sSk -i '"+probeURL+"'", 0.85)
			return true
		}
	}
	// A meta refresh to the probe host is the scriptless equivalent.
	if tag := metaRefresh.FindString(string(body)); tag != "" && strings.Contains(tag, "falx-open-redirect.example") {
		probeURL := withParam(u, name, redirectProbe)
		recordWebFinding(sink, self, "medium open-redirect "+name, "open_redirect",
			"meta refresh pointed at falx-open-redirect.example",
			"curl -sSk '"+probeURL+"'", 0.8)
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
		"../../../../../../../../../../../../etc/passwd",
		"..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
		"....//....//....//....//etc/passwd",
	}
	for _, payload := range payloads {
		body, status, _, ok := w.get(ctx, withParam(u, name, payload))
		if !ok || status >= 500 || status == 0 {
			continue
		}
		for _, sig := range traversalResponseSignatures {
			if strings.Contains(string(body), sig) {
				probeURL := withParam(u, name, payload)
				recordWebFinding(sink, self, "high path-traversal "+name, "path_traversal",
					"payload returned file signature "+strconvQuote(sig),
					"curl -sSk '"+probeURL+"'", 0.85)
				return true
			}
		}
	}
	// PHP filter wrapper: a base64-encoded PHP source or passwd file confirms LFI
	// even when traversal path signatures are filtered.
	for _, payload := range []string{
		"php://filter/convert.base64-encode/resource=index.php",
		"php://filter/convert.base64-encode/resource=/etc/passwd",
	} {
		body, status, _, ok := w.get(ctx, withParam(u, name, payload))
		if !ok || status >= 500 || status == 0 {
			continue
		}
		if strings.Contains(string(body), "PD9waHA") || strings.Contains(string(body), "cm9vdDp4OjA6MD") {
			probeURL := withParam(u, name, payload)
			recordWebFinding(sink, self, "high path-traversal "+name, "path_traversal",
				"PHP filter wrapper returned base64-encoded file content",
				"curl -sSk '"+probeURL+"'", 0.85)
			return true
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
		var path string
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
