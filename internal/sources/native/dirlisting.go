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

// dirListingPaths are common directories that are sometimes left browsable.
var dirListingPaths = []string{
	"/uploads/", "/backup/", "/backups/", "/files/", "/images/",
	"/logs/", "/data/", "/private/", "/download/", "/downloads/",
	"/assets/", "/static/", "/tmp/", "/old/",
}

// DirectoryListing looks for web servers with directory indexes enabled on
// common upload, backup and asset directories. A hit is confirmed by the
// directory-index page itself, not just a 200 status. It is active and heavy,
// so it runs only in full mode.
type DirectoryListing struct {
	Client Doer
}

// NewDirectoryListing returns the prober with the shared target-facing client.
func NewDirectoryListing() *DirectoryListing {
	return &DirectoryListing{Client: newProbeClient(8 * time.Second)}
}

// Capability marks it active, heavy and consuming a web target.
func (d *DirectoryListing) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/dirlisting",
		Consumes: []graph.EntityType{graph.TypeHost, graph.TypeIP, graph.TypeService},
		Produces: []graph.EntityType{graph.TypeFinding, graph.TypeURL},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (d *DirectoryListing) Available(sources.Env) bool { return true }

// Collect probes the common directories on the target's working scheme.
func (d *DirectoryListing) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host := in.Key
	base, ok := d.workingBase(ctx, host)
	if !ok {
		return nil
	}
	typ := in.Type
	if typ == "" {
		typ = graph.TypeHost
	}
	self := sink.Entity(typ, host, host)
	for _, path := range dirListingPaths {
		body, status, ct, ok := d.get(ctx, base+path)
		if !ok || status != http.StatusOK || !isDirectoryIndex(body, ct) {
			continue
		}
		u := base + path
		sink.Entity(graph.TypeURL, u, u)
		sink.Fact(self, "finding", "medium exposed-directory-listing "+path, 0.8)
		sink.Fact(self, "exposure", "directory_listing", 0.8)
	}
	return nil
}

// workingBase returns the scheme://host that answers, and false when nothing
// answers or the host returns 200 for a random path (a soft 404).
func (d *DirectoryListing) workingBase(ctx context.Context, host string) (string, bool) {
	for _, scheme := range []string{"https://", "http://"} {
		base := scheme + host
		if _, status, _, ok := d.get(ctx, base+"/"); !ok || status == 0 {
			continue
		}
		if _, status, _, ok := d.get(ctx, base+"/falx-nonexistent-7d1c4a90"); ok && status == http.StatusOK {
			return "", false
		}
		return base, true
	}
	return "", false
}

func (d *DirectoryListing) get(ctx context.Context, rawURL string) ([]byte, int, string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, "", false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, 0, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), true
}

// isDirectoryIndex reports whether the response is a classic generated directory
// listing: an "Index of" title, or an "Index of" heading plus a parent-directory
// link (which distinguishes a real listing from prose that mentions the phrase).
func isDirectoryIndex(body []byte, contentType string) bool {
	if contentType != "" && !strings.Contains(contentType, "html") && !strings.Contains(contentType, "text/plain") {
		return false
	}
	s := strings.ToLower(string(body))
	if strings.Contains(s, "<title>index of") {
		return true
	}
	return strings.Contains(s, "index of /") && strings.Contains(s, "parent directory")
}
