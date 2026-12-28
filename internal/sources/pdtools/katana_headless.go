package pdtools

import (
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// KatanaHeadless runs katana's headless hybrid crawler once per origin to
// capture XHR/fetch requests and forms that a static HTML crawler never sees.
type KatanaHeadless struct {
	Runner Runner
	Depth  string

	mu   sync.Mutex
	seen map[string]bool
}

// NewKatanaHeadless constructs a headless-browser katana source.
func NewKatanaHeadless() *KatanaHeadless {
	return &KatanaHeadless{Runner: defaultRunner, Depth: "2"}
}

// Capability describes the headless katana source's graph behavior.
func (k *KatanaHeadless) Capability() sources.Capability {
	return sources.Capability{
		Name:     "pdtools/katana-headless",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeURL, graph.TypeEndpoint},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available requires both katana and a local Chrome/Chromium browser.
func (k *KatanaHeadless) Available(sources.Env) bool {
	return available("katana") && chromeInstalled()
}

// Collect crawls the target with headless Chrome and emits discovered URLs.
func (k *KatanaHeadless) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if !safeArg(in.Key) || sources.IsLogoutURL(in.Key) {
		return nil
	}
	u, err := url.Parse(in.Key)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil //nolint:nilerr // non-HTTP entities are not katana targets
	}
	origin := u.Scheme + "://" + u.Host
	k.mu.Lock()
	if k.seen == nil {
		k.seen = map[string]bool{}
	}
	if k.seen[origin] {
		k.mu.Unlock()
		return nil
	}
	k.seen[origin] = true
	k.mu.Unlock()

	depth := k.Depth
	if depth == "" {
		depth = "2"
	}
	args := []string{"-silent", "-hl", "-sc", "-nos", "-jc", "-d", depth, "-u", in.Key, "-cos", logoutCrawlExclude}
	args = append(args, authArgs(ctx)...)
	out, err := k.Runner.Run(ctx, "katana", args, nil)
	if err != nil {
		return err
	}
	emitCrawledURLs(out, sink)
	return nil
}

// chromeInstalled reports whether a system Chrome/Chromium/Edge binary is
// available for katana's -sc flag.
func chromeInstalled() bool {
	if p := os.Getenv("CHROME_PATH"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			base := os.Getenv(env)
			if base == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
			)
		}
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		)
	default:
		candidates = append(candidates,
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
			"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge",
		)
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, err := os.Stat(c); err == nil {
			return true
		}
	}
	for _, name := range []string{"google-chrome", "chrome", "chromium", "chromium-browser", "msedge"} {
		if _, err := exec.LookPath(name); err == nil {
			return true
		}
	}
	return false
}
