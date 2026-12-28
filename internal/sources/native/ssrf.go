package native

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// ssrfParams are input names conventionally used for server-fetched URLs.
var ssrfParams = map[string]bool{
	"url": true, "uri": true, "link": true, "src": true, "dest": true,
	"destination": true, "target": true, "host": true, "domain": true,
	"callback": true, "webhook": true, "feed": true, "proxy": true,
	"endpoint": true, "service": true, "site": true,
}

// ssrfCallbackServer is a tiny process-local HTTP listener that confirms
// server-side requests. It is started lazily and records only random nonces.
type ssrfCallbackServer struct {
	once sync.Once
	port string
	err  error

	mu      sync.Mutex
	pending map[string]chan struct{}
}

var ssrfCallbacks = &ssrfCallbackServer{}

func (s *ssrfCallbackServer) ensure() error {
	s.once.Do(func() {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "0.0.0.0:0") //nolint:gosec // the callback listener must be reachable from the target being scanned
		if err != nil {
			s.err = err
			return
		}
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			s.err = err
			return
		}
		s.port = port
		s.pending = map[string]chan struct{}{}
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/")
			s.mu.Lock()
			for nonce, ch := range s.pending {
				if strings.HasPrefix(path, nonce) {
					select {
					case ch <- struct{}{}:
					default:
					}
					break
				}
			}
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		})
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
	})
	return s.err
}

// callbackHost chooses an address the target can use to reach this scanner.
// FALX_CALLBACK_HOST overrides it for targets that need a public callback host.
func callbackHost(targetURL string) string {
	if host := strings.TrimSpace(os.Getenv("FALX_CALLBACK_HOST")); host != "" {
		return host
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(context.Background(), "udp", net.JoinHostPort(u.Hostname(), port))
	if err == nil {
		local := conn.LocalAddr()
		_ = conn.Close()
		if addr, ok := local.(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.IsUnspecified() {
			return addr.IP.String()
		}
	}
	return "127.0.0.1"
}

func randomNonce() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "falxssrfprobe"
	}
	return hex.EncodeToString(b)
}

// startSSRFProbe registers a nonce and returns the callback URL and a wait
// function that reports whether the target called it.
func startSSRFProbe(targetURL string) (callback string, wait func(context.Context) bool, cleanup func(), ok bool) {
	if err := ssrfCallbacks.ensure(); err != nil {
		return "", nil, nil, false
	}
	nonce := randomNonce()
	ch := make(chan struct{}, 1)
	ssrfCallbacks.mu.Lock()
	ssrfCallbacks.pending[nonce] = ch
	ssrfCallbacks.mu.Unlock()
	cleanup = func() {
		ssrfCallbacks.mu.Lock()
		delete(ssrfCallbacks.pending, nonce)
		ssrfCallbacks.mu.Unlock()
	}
	host := callbackHost(targetURL)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	callback = "http://" + net.JoinHostPort(host, ssrfCallbacks.port) + "/" + nonce
	wait = func(ctx context.Context) bool {
		timer := time.NewTimer(900 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ch:
			return true
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
	return callback, wait, cleanup, true
}

func (w *WebVuln) checkSSRFGet(ctx context.Context, u *url.URL, name string, sink sources.Sink, self graph.Ref) bool {
	callback, wait, cleanup, ok := startSSRFProbe(u.String())
	if !ok {
		return false
	}
	defer cleanup()
	if _, _, _, ok := w.get(ctx, withParam(u, name, callback)); !ok {
		return false
	}
	if !wait(ctx) {
		return false
	}
	probeURL := withParam(u, name, callback)
	recordWebFinding(sink, self, "high ssrf "+name, "ssrf",
		"GET "+probeURL+" caused the server to call back to "+callback,
		"curl -sSk '"+probeURL+"'", 0.85)
	return true
}
