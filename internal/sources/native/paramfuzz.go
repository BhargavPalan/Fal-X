package native

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// paramWordlist is a compact set of parameter names commonly accepted by web
// frameworks and application routes. Public endpoints that do not change for
// unknown parameters are used as controls, so a hit is a parameter that actually
// alters the response.
var paramWordlist = []string{
	"id", "userId", "user_id", "user", "username", "email", "name", "q", "query",
	"search", "page", "limit", "offset", "sort", "order", "filter", "category",
	"product", "item", "file", "filename", "path", "dir", "folder", "download",
	"read", "load", "include", "src", "image", "img", "url", "uri", "link", "next",
	"redirect", "redirect_uri", "return", "returnUrl", "dest", "target", "callback",
	"template", "view", "render", "lang", "locale", "action", "format", "debug",
	"test", "cmd", "command", "exec", "host", "ip", "domain", "xml", "data", "config",
	"token", "key", "api_key", "message", "title", "type", "mode", "preview",
}

const (
	paramFuzzMaxPagesPerHost = 4
	paramFuzzMaxFindings     = 6
	paramFuzzMarker          = "falxprobe"
)

// ParamFuzz automatically discovers hidden query parameters on discovered pages
// by comparing a stable baseline against a request with a harmless marker value
// for each common parameter name. A discovered parameter URL is emitted so the
// active web checker probes it for injection, XSS, SSRF, traversal and more.
type ParamFuzz struct {
	Client Doer

	mu    sync.Mutex
	pages map[string]int
}

// NewParamFuzz returns the discovery prober with a redirect-free client.
func NewParamFuzz() *ParamFuzz {
	c := newProbeClient(10 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &ParamFuzz{Client: c}
}

// Capability marks it active, heavy and consuming a URL.
func (p *ParamFuzz) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/paramfuzz",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeURL, graph.TypeParameter, graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available is always true; it uses the standard library.
func (p *ParamFuzz) Available(sources.Env) bool { return true }

func (p *ParamFuzz) allowedPage(rawURL string) bool {
	u, ok := parseWebURL(rawURL)
	if !ok || sources.IsStaticAssetURL(rawURL) || sources.IsLogoutURL(rawURL) {
		return false
	}
	if authPagePathRe.MatchString(u.Path) || sensitiveFormRe.MatchString(u.Path) {
		return false
	}
	// Only probe pages with few existing parameters so each candidate gets a
	// clean baseline without duplicating an already-parameterised URL.
	if len(u.Query()) > 1 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pages == nil {
		p.pages = map[string]int{}
	}
	host := strings.ToLower(u.Host)
	if p.pages[host] >= paramFuzzMaxPagesPerHost {
		return false
	}
	p.pages[host]++
	return true
}

// Collect probes common parameter names on one eligible URL.
func (p *ParamFuzz) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if !p.allowedPage(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	base1, status1, ct, ok := p.get(ctx, u.String())
	if !ok || status1 < 200 || status1 >= 300 || len(base1) == 0 {
		return nil
	}
	if ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "json") && !strings.Contains(ct, "text/") {
		return nil
	}
	base2, status2, _, ok2 := p.get(ctx, u.String())
	if !ok2 {
		return nil
	}
	stable := status1 == status2 && bytes.Equal(base1, base2)
	found := 0
	wordlist := paramWordlist
	if extra := sources.EnvFromContext(ctx).ParamWordlist; len(extra) > 0 {
		wordlist = append(append([]string{}, paramWordlist...), extra...)
	}
	for _, name := range wordlist {
		if found >= paramFuzzMaxFindings {
			break
		}
		// Don't replace a parameter the URL already carries; a hidden parameter is
		// one the page would not normally receive.
		if u.Query().Has(name) {
			continue
		}
		next := *u
		q := next.Query()
		q.Set(name, paramFuzzMarker)
		next.RawQuery = q.Encode()
		probeURL := next.String()
		body, status, _, ok := p.get(ctx, probeURL)
		if !ok || status == 0 {
			continue
		}
		discovered := false
		reason := ""
		switch {
		case status != status1:
			discovered = true
			reason = "status changed from " + httpStatusText(status1) + " to " + httpStatusText(status)
		case bytes.Contains(body, []byte(paramFuzzMarker)) && !bytes.Contains(base1, []byte(paramFuzzMarker)):
			discovered = true
			reason = "parameter value was reflected in the response"
		case stable && !bytes.Equal(body, base1):
			discovered = true
			reason = "response body changed for the parameter"
		}
		if !discovered {
			continue
		}
		onURL := sink.Entity(graph.TypeURL, probeURL, probeURL)
		pe := sink.Entity(graph.TypeParameter, name+"@query", name)
		sink.Edge(onURL, pe, graph.RelHasParam, 0.9)
		recordWebFinding(sink, onURL, "low hidden-parameter "+name, "hidden_parameter",
			"adding ?"+name+"="+paramFuzzMarker+" changed the response: "+reason,
			"curl -sSk '"+probeURL+"'", 0.7)
		found++
	}
	return nil
}

func (p *ParamFuzz) get(ctx context.Context, rawURL string) ([]byte, int, string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, "", false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, 0, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), true
}

func httpStatusText(code int) string {
	if code == 0 {
		return "0"
	}
	return http.StatusText(code)
}
