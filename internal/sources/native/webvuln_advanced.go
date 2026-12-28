package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// checkCacheDeception requests an authenticated page under an attacker-chosen
// static-looking path and reports when a cacheable response mirrors the
// authenticated content and is also served without credentials.
func (w *WebVuln) checkCacheDeception(ctx context.Context, u *url.URL, baseBody []byte, baseStatus int, sink sources.Sink, self graph.Ref) bool {
	if !authConfigured(ctx) || baseStatus < 200 || baseStatus >= 300 || len(bytes.TrimSpace(baseBody)) < 20 {
		return false
	}
	if looksLikeAuthGate(baseBody) || sources.IsStaticAssetURL(u.String()) {
		return false
	}
	if !w.extraOnce("cache-deception:" + u.Scheme + "://" + u.Host + u.Path) {
		return false
	}
	variant := *u
	variant.RawQuery = ""
	variant.Fragment = ""
	basePath := strings.TrimSuffix(u.Path, "/")
	if basePath == "" {
		basePath = "/home"
	}
	variant.Path = basePath + "/falx-cache.css"

	body, status, hdr, ok := w.getHeaders(ctx, variant.String())
	if !ok || status != http.StatusOK || len(bytes.TrimSpace(body)) < 20 {
		return false
	}
	if !similarBodies(baseBody, body) && !sensitiveBodyMarker(body) {
		return false
	}
	if !cacheableResponse(hdr) {
		return false
	}
	anonBody, anonStatus, _, anonOK := w.getWithoutAuth(variant.String())
	if !anonOK || anonStatus != http.StatusOK || !similarBodies(body, anonBody) {
		return false
	}
	recordWebFinding(sink, self, "medium web-cache-deception "+variant.Path, "cache_deception",
		"authenticated content was served at "+variant.Path+" with cache headers ("+cacheHeaderSummary(hdr)+") and identical content was returned without credentials",
		"curl -sSk '"+variant.String()+"' ; curl -sSk -D - '"+variant.String()+"'", 0.8)
	return true
}

func sensitiveBodyMarker(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, marker := range []string{"log out", "logout", "sign out", "dashboard", "my account", "profile", "welcome"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func cacheableResponse(hdr http.Header) bool {
	if hdr == nil {
		return false
	}
	for _, name := range []string{"X-Cache", "CF-Cache-Status", "X-Proxy-Cache", "X-Varnish"} {
		v := strings.ToLower(hdr.Get(name))
		if strings.Contains(v, "hit") {
			return true
		}
	}
	cc := strings.ToLower(hdr.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "private") {
		return false
	}
	if hdr.Get("Age") != "" {
		return true
	}
	return strings.Contains(cc, "public") || strings.Contains(cc, "max-age") || strings.Contains(cc, "s-maxage")
}

func cacheHeaderSummary(hdr http.Header) string {
	var parts []string
	for _, name := range []string{"Cache-Control", "X-Cache", "CF-Cache-Status", "Age"} {
		if v := hdr.Get(name); v != "" {
			parts = append(parts, name+": "+v)
		}
	}
	return strings.Join(parts, "; ")
}

// checkRequestSmuggling sends one ambiguous Content-Length plus
// Transfer-Encoding request to the origin and reports when the server emits
// more than one response, proving the front-end and back-end disagree on where
// the request ends. The smuggled suffix is a harmless GET to a random marker.
func (w *WebVuln) checkRequestSmuggling(ctx context.Context, u *url.URL, sink sources.Sink, self graph.Ref) bool {
	if !w.extraOnce("smuggle:" + u.Scheme + "://" + u.Host) {
		return false
	}
	nonce := randomNonce()[:12]
	rawPath := u.RequestURI()
	if rawPath == "" {
		rawPath = "/"
	}
	body := "0\r\n\r\nGET /falx-smuggle-" + nonce + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: close\r\n\r\n"
	req := "POST " + rawPath + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"User-Agent: fal-x\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: keep-alive\r\n\r\n" + body

	responses, ok := rawExchange(ctx, u, []byte(req), 2*time.Second)
	if !ok || responses < 2 {
		return false
	}
	// A second response for a single request indicates the ambiguous body was
	// interpreted by both framing rules on the same connection.
	recordWebFinding(sink, self, "high http-request-smuggling "+u.Host, "request_smuggling",
		"one request carrying both Content-Length and Transfer-Encoding produced "+itoa(responses)+" HTTP responses on the connection (smuggled marker /falx-smuggle-"+nonce+")",
		"printf '"+strings.ReplaceAll(req, "\r", `\r`)+"' | openssl s_client -connect "+u.Host+" -quiet", 0.78)
	return true
}

// rawExchange writes raw bytes to the origin and counts HTTP response status
// lines received within the read window.
func rawExchange(ctx context.Context, u *url.URL, request []byte, wait time.Duration) (int, bool) {
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: hostOnly(host), InsecureSkipVerify: true}) //nolint:gosec // probe against target with possible self-signed cert
		if err := tc.HandshakeContext(ctx); err != nil {
			return 0, false
		}
		conn = tc
	}
	_ = conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write(request); err != nil {
		return 0, false
	}
	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	for buf.Len() < 64<<10 {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			break
		}
	}
	if buf.Len() == 0 {
		return 0, false
	}
	data := buf.String()
	reader := bufio.NewReader(bytes.NewReader(buf.Bytes()))
	count := 0
	for count < 4 {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			break
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		count++
	}
	if count == 0 {
		// Some front ends speak non-standard HTTP; fall back to exact status-line
		// prefixes at the start of a line only.
		for _, line := range strings.Split(data, "\r\n") {
			if strings.HasPrefix(line, "HTTP/1.0 ") || strings.HasPrefix(line, "HTTP/1.1 ") {
				count++
			}
		}
	}
	return count, true
}

// checkWSDL probes common WSDL locations once per origin and reports exposed
// SOAP service descriptions.
func (w *WebVuln) checkWSDL(ctx context.Context, u *url.URL, sink sources.Sink, self graph.Ref) bool {
	origin := u.Scheme + "://" + u.Host
	if !w.extraOnce("wsdl:" + origin) {
		return false
	}
	for _, p := range []string{"/?wsdl", "/wsdl", "/service?wsdl", "/soap?wsdl", "/webservice?wsdl"} {
		if ctx.Err() != nil {
			return false
		}
		body, status, _, ok := w.get(ctx, origin+p)
		if !ok || status != http.StatusOK || !bytes.Contains(body, []byte("definitions")) {
			continue
		}
		lower := strings.ToLower(string(body))
		if !strings.Contains(lower, "wsdl") {
			continue
		}
		recordWebFinding(sink, self, "low exposed-wsdl "+p, "exposed_wsdl",
			"WSDL definitions document was served at "+origin+p,
			"curl -sSk '"+origin+p+"'", 0.85)
		return true
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
