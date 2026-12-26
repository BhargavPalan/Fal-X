package native

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// maxCrawlLinks bounds how many linked URLs one page may add, so a large menu
// cannot fan out without limit. The engine's fan-out brake bounds the run further.
const maxCrawlLinks = 200

// maxCrawlBody bounds how much HTML is read to find links.
const maxCrawlBody = 512 << 10

// WebCrawl fetches a discovered HTML page and emits the same-host URLs it links to,
// together with any query parameter names on them. It is the lightweight native
// crawler: it needs no external tool to turn one seed URL into the pages, forms,
// scripts and parameters that deeper checks then inspect.
type WebCrawl struct {
	Client Doer
}

// NewWebCrawl returns a crawler using the shared target-facing probe client.
func NewWebCrawl() *WebCrawl {
	return &WebCrawl{Client: newProbeClient(10 * time.Second)}
}

// Capability marks the crawl active, consuming a URL and producing URLs and parameters.
func (w *WebCrawl) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/webcrawl",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeURL, graph.TypeParameter},
		Passive:  false,
		Cost:     1,
	}
}

// Available is always true; it uses the standard library.
func (w *WebCrawl) Available(sources.Env) bool { return true }

// Collect fetches the URL and emits same-host links and discovered query parameters.
func (w *WebCrawl) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if sources.IsStaticAssetURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "xml") && !strings.Contains(ct, "text/plain") {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCrawlBody))
	if len(body) == 0 {
		return nil
	}
	// If the server redirected, resolve links against where the page actually lives.
	base := u
	if resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL
	}
	sink.Entity(graph.TypeURL, in.Key, in.Key)
	seenURL := map[string]bool{}
	seenParam := map[string]bool{}
	added := 0
	for _, ref := range extractPageRefs(body, base) {
		if seenURL[ref] || added >= maxCrawlLinks || sources.IsLogoutURL(ref) {
			continue
		}
		seenURL[ref] = true
		uRef := sink.Entity(graph.TypeURL, ref, ref)
		added++
		for _, name := range queryParamNames(ref) {
			if seenParam[name] {
				continue
			}
			seenParam[name] = true
			pe := sink.Entity(graph.TypeParameter, name+"@query", name)
			sink.Edge(uRef, pe, graph.RelHasParam, 0.8)
		}
	}
	// GET forms name parameters that never appear in a link, so materialise one URL
	// per form with all its fields. The active checks can then test those inputs.
	for _, ref := range formQueryURLs(body, base) {
		if seenURL[ref] || added >= maxCrawlLinks || sources.IsLogoutURL(ref) {
			continue
		}
		seenURL[ref] = true
		uRef := sink.Entity(graph.TypeURL, ref, ref)
		added++
		for _, name := range queryParamNames(ref) {
			if seenParam[name] {
				continue
			}
			seenParam[name] = true
			pe := sink.Entity(graph.TypeParameter, name+"@query", name)
			sink.Edge(uRef, pe, graph.RelHasParam, 0.8)
		}
	}
	return nil
}
