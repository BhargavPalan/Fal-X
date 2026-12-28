package native

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

const domXSSMarker = `falxdom"><svg/onload=alert('falxdom')>`

// Browser runs a headless Chrome/Chromium DOM dump on parameterised pages to
// confirm DOM-based XSS: when the rendered DOM contains the injected marker but
// the raw HTTP response did not, client-side script built the sink.
type Browser struct {
	ChromePath string
	// Runner is injectable for tests; it receives the Chrome arguments and
	// returns stdout (the dumped DOM).
	Runner func(ctx context.Context, args []string) ([]byte, error)

	mu    sync.Mutex
	hosts map[string]int
	seen  map[string]bool

	cdpMu  sync.Mutex
	cdpMgr *cdpManager
	cdpErr error
}

// NewBrowser returns the headless DOM checker.
func NewBrowser() *Browser { return &Browser{} }

func (b *Browser) once(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	if b.seen[key] {
		return false
	}
	b.seen[key] = true
	return true
}

// Capability marks it active, heavy and consuming a URL.
func (b *Browser) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/browser",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available reports whether a Chrome/Chromium binary is usable.
func (b *Browser) Available(sources.Env) bool {
	if strings.TrimSpace(b.ChromePath) != "" || b.Runner != nil {
		return true
	}
	_, ok := findChromeBinary()
	return ok
}

const maxBrowserProbesPerHost = 4

// Collect injects a DOM XSS marker into query parameters and compares the raw
// HTTP response with Chrome's rendered DOM.
func (b *Browser) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if sources.IsStaticAssetURL(in.Key) || sources.IsLogoutURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	// Parameter-free pages still get one browser pass for storage, XHR and
	// client-side issue discovery.
	if len(u.Query()) == 0 {
		if b.Runner == nil && b.once("browser-page:"+u.Scheme+"://"+u.Host) {
			b.inspectPage(ctx, in, u.String(), sink)
		}
		return nil
	}
	b.mu.Lock()
	if b.hosts == nil {
		b.hosts = map[string]int{}
	}
	if b.hosts[u.Host] >= maxBrowserProbesPerHost {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()

	names := make([]string, 0, len(u.Query()))
	for _, name := range sortedMapKeys(u.Query()) {
		if name != "" && len(names) < 3 {
			names = append(names, name)
		}
	}
	// Raw response baseline uses no ambient auth, matching the browser session.
	rawClient := &http.Client{Timeout: 8 * time.Second}
	for _, name := range names {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // cancellation stops probing without failing the scan
		}
		probeURL := withParam(u, name, domXSSMarker)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "fal-x")
		resp, err := rawClient.Do(req)
		if err != nil {
			continue
		}
		rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			continue
		}
		if strings.Contains(string(rawBody), domXSSMarker) || strings.Contains(string(rawBody), "falxdom") {
			continue // server-side reflection is handled by the HTTP XSS check
		}
		b.mu.Lock()
		if b.hosts[u.Host] >= maxBrowserProbesPerHost {
			b.mu.Unlock()
			return nil
		}
		b.hosts[u.Host]++
		b.mu.Unlock()

		if b.Runner != nil {
			dom, err := b.dumpDOM(ctx, probeURL)
			if err != nil || len(dom) == 0 {
				continue
			}
			if domXSSPresent(dom) {
				b.recordDOMXSS(sink, u.String(), name, probeURL, "", 0.85)
			}
			continue
		}
		ins := b.inspectPage(ctx, in, probeURL, sink)
		if ins == nil {
			dom, err := b.dumpDOM(ctx, probeURL)
			if err != nil || len(dom) == 0 {
				continue
			}
			if domXSSPresent(dom) {
				b.recordDOMXSS(sink, u.String(), name, probeURL, "", 0.85)
			}
			continue
		}
		alerted := false
		for _, a := range ins.Alerts {
			if strings.Contains(a, "falxdom") {
				alerted = true
			}
		}
		if alerted || domXSSPresent([]byte(ins.HTML)) {
			b.recordDOMXSS(sink, u.String(), name, probeURL, ins.Screenshot, 0.9)
		}
	}
	return nil
}

func (b *Browser) inspectPage(ctx context.Context, in graph.Entity, rawURL string, sink sources.Sink) *browserInspection {
	ins, err := b.inspectCDP(ctx, rawURL)
	if err != nil || ins == nil {
		return nil
	}
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)
	if ins.Screenshot != "" {
		sink.Fact(self, "screenshot", ins.Screenshot, 0.8)
	}
	b.browserStorageSecrets(in, ins, sink)
	b.browserNetwork(ctx, in, sink, ins)
	b.browserClientIssues(in, ins, sink)
	return ins
}

func domXSSPresent(dom []byte) bool {
	s := string(dom)
	return strings.Contains(s, domXSSMarker) || strings.Contains(s, `<svg/onload=alert('falxdom')>`) || strings.Contains(s, `<svg/onload=alert(1)>`)
}

func (b *Browser) recordDOMXSS(sink sources.Sink, pageURL, name, probeURL, screenshot string, confidence float64) {
	self := sink.Entity(graph.TypeURL, pageURL, pageURL)
	evidence := "rendered DOM contains the marker for parameter " + name + " while the raw HTTP response did not (DOM XSS)"
	if screenshot != "" {
		evidence += "; screenshot " + screenshot
	}
	recordWebFinding(sink, self, "high dom-xss "+name, "dom_xss", evidence,
		"# Open in a browser with parameter "+name+"="+domXSSMarker+" and observe script execution; original URL "+probeURL, confidence)
}

func sortedMapKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (b *Browser) dumpDOM(ctx context.Context, rawURL string) ([]byte, error) {
	args := []string{"--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
		"--virtual-time-budget=3000", "--dump-dom", rawURL}
	if b.Runner != nil {
		return b.Runner(ctx, args)
	}
	path := b.ChromePath
	if path == "" {
		p, ok := findChromeBinary()
		if !ok {
			return nil, os.ErrNotExist
		}
		path = p
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, args...)
	return cmd.Output()
}

func findChromeBinary() (string, bool) {
	if p := strings.TrimSpace(os.Getenv("CHROME_PATH")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if base := os.Getenv(env); base != "" {
				candidates = append(candidates,
					filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
			}
		}
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
	default:
		candidates = append(candidates,
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
			"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge")
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, true
		}
	}
	for _, name := range []string{"google-chrome", "chrome", "chromium", "chromium-browser", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}
