package native

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

var websocketPaths = []string{"/ws", "/websocket", "/socket", "/realtime", "/graphql", "/subscriptions", "/socket.io/"}

// WebSockets checks common WebSocket paths for unauthenticated handshakes and
// acceptance of arbitrary cross-origin connections. It is active and heavy and
// runs once per origin.
type WebSockets struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewWebSockets returns the WebSocket handshake checker.
func NewWebSockets() *WebSockets { return &WebSockets{} }

// Capability marks it active, heavy and consuming a URL.
func (w *WebSockets) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/websockets",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (w *WebSockets) Available(sources.Env) bool { return true }

// Collect checks WebSocket handshake paths on the URL's origin.
func (w *WebSockets) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if sources.IsStaticAssetURL(in.Key) || sources.IsLogoutURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	w.mu.Lock()
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	if w.seen[origin] {
		w.mu.Unlock()
		return nil
	}
	w.seen[origin] = true
	w.mu.Unlock()

	env := sources.EnvFromContext(ctx)
	evilOrigin := "https://falx-ws-origin.example"
	for _, p := range websocketPaths {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // cancellation stops websocket checks without failing the scan
		}
		target := origin + p
		// 1. No authentication + attacker-controlled Origin.
		if status := wsHandshake(ctx, u.Scheme, u.Host, p, evilOrigin, nil); status == 101 {
			self := sink.Entity(graph.TypeURL, target, target)
			recordWebFinding(sink, self, "medium websocket-unauthenticated", "websocket_unauthenticated",
				"WebSocket handshake at "+p+" succeeded without authentication (HTTP 101)",
				"curl -sSk -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: "+evilOrigin+"' '"+target+"'", 0.82)
			recordWebFinding(sink, self, "medium websocket-cross-origin", "websocket_cross_origin",
				"WebSocket handshake at "+p+" accepted arbitrary Origin "+evilOrigin+" (HTTP 101)",
				"curl -sSk -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: "+evilOrigin+"' '"+target+"'", 0.82)
			continue
		}
		// 2. With session auth if configured + attacker-controlled Origin.
		if env.Auth != nil && len(env.Auth.Headers) > 0 {
			authHeaders := map[string]string{}
			if c := env.Auth.Header("Cookie"); c != "" {
				authHeaders["Cookie"] = c
			}
			if a := env.Auth.Header("Authorization"); a != "" {
				authHeaders["Authorization"] = a
			}
			if len(authHeaders) > 0 && wsHandshake(ctx, u.Scheme, u.Host, p, evilOrigin, authHeaders) == 101 {
				self := sink.Entity(graph.TypeURL, target, target)
				recordWebFinding(sink, self, "medium websocket-cross-origin", "websocket_cross_origin",
					"authenticated WebSocket handshake at "+p+" accepted arbitrary Origin "+evilOrigin+" (HTTP 101)",
					"curl -sSk -i -N -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: "+evilOrigin+"' '"+target+"'", 0.85)
			}
		}
	}
	return nil
}

func wsHandshake(ctx context.Context, scheme, host, path, origin string, headers map[string]string) int {
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return 0
	}
	defer conn.Close()
	if scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: hostOnly(host), InsecureSkipVerify: true}) //nolint:gosec // websocket probe against self-signed targets
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return 0
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	var b strings.Builder
	b.WriteString("GET " + path + " HTTP/1.1\r\n")
	b.WriteString("Host: " + host + "\r\n")
	b.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	b.WriteString("Sec-WebSocket-Key: " + key + "\r\n")
	b.WriteString("Sec-WebSocket-Version: 13\r\n")
	b.WriteString("Origin: " + origin + "\r\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return 0
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return 0
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 {
		return 0
	}
	code := 0
	for _, c := range parts[1] {
		if c < '0' || c > '9' {
			break
		}
		code = code*10 + int(c-'0')
	}
	return code
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	if u, err := url.Parse("//" + hostport); err == nil {
		return u.Hostname()
	}
	return hostport
}
