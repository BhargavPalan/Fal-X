package verify

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/sources/native"
)

// ReplayRequest is an exported replayable HTTP request parsed from a stored curl
// reproduction.
type ReplayRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// ParseReproduction parses a stored curl reproduction into a replayable request.
func ParseReproduction(raw string) (ReplayRequest, bool) {
	s, ok := parseCurlCommand(raw)
	if !ok {
		return ReplayRequest{}, false
	}
	return ReplayRequest{Method: s.Method, URL: s.URL, Headers: s.Headers, Body: s.Body}, true
}

// EvaluateReplay runs the class-specific verification predicate over a replay
// response.
func EvaluateReplay(class string, body []byte, status int, hdr http.Header, reached bool) (Verdict, string) {
	return verifyReplay(class, body, status, hdr, reached)
}

// ReplayWithClient executes a ReplayRequest with the provided client. It returns
// the bounded response body, status, headers and whether the target answered.
func ReplayWithClient(ctx context.Context, client *http.Client, spec ReplayRequest) ([]byte, int, http.Header, bool) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, spec.URL, bytes.NewReader(spec.Body))
	if err != nil {
		return nil, 0, nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifyBody))
	return body, resp.StatusCode, resp.Header, true
}

// RequestChecker is implemented by checkers that can replay a full HTTP request
// (method, headers, body). Verification falls back to GET-only Checker for
// checkers that do not implement it.
type RequestChecker interface {
	Request(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (body2 []byte, status int, hdr http.Header, reached bool)
}

// replaySpec is the subset of a stored curl reproduction needed to re-check a
// finding.
type replaySpec struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// replayCand re-checks a normalized finding by replaying its stored curl
// reproduction and applying a class-specific predicate.
type replayCand struct {
	id int64
	f  findings.Finding
}

func (c replayCand) entityID() int64 { return c.id }
func (c replayCand) label() string   { return c.f.Class }
func (c replayCand) assetHint() string {
	return c.f.Asset
}
func (c replayCand) exactFingerprint() (string, bool) { return c.f.Fingerprint, true }
func (c replayCand) confirmedFinding() (string, string) {
	return c.f.Value, c.f.Class
}
func (c replayCand) check(ctx context.Context, chk Checker) (Verdict, string) {
	spec, ok := parseCurlCommand(c.f.Reproduction)
	if !ok {
		return Inconclusive, "the stored reproduction could not be replayed safely"
	}
	// Boolean SQLi reproductions contain two commands separated by " ; ".
	if c.f.Class == "sql-injection" && strings.Contains(c.f.Reproduction, " ; ") {
		parts := strings.SplitN(c.f.Reproduction, " ; ", 2)
		a, okA := parseCurlCommand(parts[0])
		b, okB := parseCurlCommand(parts[1])
		if okA && okB {
			bodyA, statusA, _, reachedA := doReplay(ctx, chk, a)
			bodyB, statusB, _, reachedB := doReplay(ctx, chk, b)
			if reachedA && reachedB && statusA == http.StatusOK && statusB == http.StatusOK {
				if !bytes.Equal(bodyA, bodyB) {
					return Confirmed, "true and false reproductions still return different responses"
				}
				return Refuted, "true and false reproductions now return identical responses"
			}
			if !reachedA || !reachedB {
				return Inconclusive, "the target did not respond"
			}
			return Inconclusive, "the boolean reproduction returned HTTP statuses that could not be compared"
		}
	}
	body, status, hdr, reached := doReplay(ctx, chk, spec)
	return verifyReplay(c.f.Class, body, status, hdr, reached)
}

func doReplay(ctx context.Context, chk Checker, spec replaySpec) ([]byte, int, http.Header, bool) {
	if rc, ok := chk.(RequestChecker); ok {
		return rc.Request(ctx, spec.Method, spec.URL, spec.Headers, spec.Body)
	}
	if spec.Method == http.MethodGet && len(spec.Body) == 0 {
		body, status, reached := chk.Get(ctx, spec.URL)
		return body, status, nil, reached
	}
	return nil, 0, nil, false
}

// supportedReplayClasses are the normalized classes whose stored reproduction can
// be safely replayed with a deterministic predicate.
func supportedReplayClass(class string) bool {
	switch class {
	case "reflected-xss", "stored-xss", "ssti", "path-traversal", "open-redirect",
		"crlf-injection", "host-header-injection", "sql-injection", "default-credentials",
		"nosql-injection", "authentication-bypass", "access-control-bypass", "idor", "jwt",
		"exposed-backup", "hidden-parameter", "server-error", "server-debug", "type-confusion":
		return true
	}
	return false
}

func verifyReplay(class string, body []byte, status int, hdr http.Header, reached bool) (Verdict, string) {
	if !reached {
		return Inconclusive, "the target did not respond"
	}
	if class == "server_error" {
		if status >= 500 {
			return Confirmed, "the malformed input still triggers HTTP " + http.StatusText(status)
		}
		return Refuted, "the malformed input no longer triggers a server error"
	}
	if class == "server_debug" {
		if strings.Contains(strings.ToLower(string(body)), "traceback") || strings.Contains(strings.ToLower(string(body)), "stack trace") || strings.Contains(strings.ToLower(string(body)), "panic:") {
			return Confirmed, "the malformed input still discloses a debug trace"
		}
		return Refuted, "the response no longer contains a debug trace"
	}
	if class == "type_confusion" {
		if status >= 500 {
			return Confirmed, "the type-mutated request still triggers a server error"
		}
		return Refuted, "the type-mutated request no longer triggers a server error"
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return Inconclusive, "the target returned a transient status " + http.StatusText(status)
	}
	lower := strings.ToLower(string(body))
	switch class {
	case "reflected-xss", "stored-xss":
		if strings.Contains(string(body), `falx92"><svg/onload=alert(1)>`) || strings.Contains(string(body), `<svg/onload=alert(1)>`) {
			return Confirmed, "the XSS marker is still reflected unescaped"
		}
		if status >= 200 && status < 500 {
			return Refuted, "the response no longer contains the unescaped XSS marker"
		}
	case "ssti":
		if strings.Contains(string(body), "9359") {
			return Confirmed, "the template arithmetic result 9359 is still rendered"
		}
		if status >= 200 && status < 500 {
			return Refuted, "the template arithmetic result is no longer present"
		}
	case "path-traversal":
		for _, sig := range []string{"root:x:0:0:", "root:*:0:0:", "[fonts]", "for 16-bit app support"} {
			if strings.Contains(string(body), sig) {
				return Confirmed, "the traversal payload still returns file signature " + sig
			}
		}
		if status == http.StatusForbidden || status == http.StatusUnauthorized || status == http.StatusUnprocessableEntity {
			return Inconclusive, "the target blocked the probe with HTTP " + http.StatusText(status)
		}
		if status >= 200 && status < 500 {
			return Refuted, "the traversal payload no longer returns a file signature"
		}
	case "open-redirect":
		loc := ""
		if hdr != nil {
			loc = hdr.Get("Location")
		}
		if strings.Contains(strings.ToLower(loc), "falx-open-redirect.example") || strings.Contains(lower, "falx-open-redirect.example") {
			return Confirmed, "the redirect still points at the probe host"
		}
		if status >= 200 && status < 500 {
			return Refuted, "the response no longer redirects to the probe host"
		}
	case "crlf-injection":
		if hdr != nil && hdr.Get("X-Falx-Marker") != "" {
			return Confirmed, "the injected X-Falx-Marker header is still present"
		}
		if status >= 200 && status < 500 {
			return Refuted, "the injected response header is no longer present"
		}
	case "host-header-injection":
		loc := ""
		if hdr != nil {
			loc = hdr.Get("Location")
		}
		if strings.Contains(lower, "falx-host.example") || strings.Contains(strings.ToLower(loc), "falx-host.example") {
			return Confirmed, "the host-header marker is still reflected"
		}
		if status >= 200 && status < 500 {
			return Refuted, "the host-header marker is no longer reflected"
		}
	case "sql-injection":
		if sig := native.SQLiErrorSignature(body); sig != "" {
			return Confirmed, "the database error signature is still present: " + sig
		}
		if status == http.StatusForbidden || status == http.StatusUnauthorized {
			return Inconclusive, "the request was blocked with HTTP " + http.StatusText(status)
		}
		if status >= 200 && status < 500 {
			return Refuted, "the response no longer contains a database error signature"
		}
	case "default-credentials", "nosql-injection":
		if replayLoginSuccess(status, hdr, body) {
			return Confirmed, "the login payload still returns an authenticated response"
		}
		if status == http.StatusUnauthorized || status == http.StatusNotFound || status == http.StatusGone {
			return Refuted, "the login payload no longer authenticates"
		}
		if status >= 200 && status < 300 && hasPasswordForm(body) {
			return Refuted, "the login page now rejects the payload"
		}
		return Inconclusive, "the login response could not be classified"
	case "authentication-bypass", "access-control-bypass", "idor", "jwt":
		if status >= 200 && status < 300 {
			if hasPasswordForm(body) || strings.Contains(lower, "unauthorized") || strings.Contains(lower, "forbidden") {
				return Refuted, "the endpoint now returns an authentication gate"
			}
			return Confirmed, "the endpoint still returns accessible content with the stored request"
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusGone {
			return Refuted, "the endpoint now denies or removes the stored request"
		}
	case "exposed-backup", "hidden-parameter":
		if status >= 200 && status < 300 {
			return Confirmed, "the stored request still returns HTTP 2xx"
		}
		if status >= 400 && status < 500 {
			return Refuted, "the stored request now returns HTTP " + http.StatusText(status)
		}
	}
	return Inconclusive, "the response did not match a clear confirmed or refuted state"
}

func replayLoginSuccess(status int, hdr http.Header, body []byte) bool {
	if status >= 300 && status < 400 && hdr != nil {
		loc := strings.ToLower(hdr.Get("Location"))
		if loc != "" && !strings.Contains(loc, "login") && !strings.Contains(loc, "signin") &&
			!strings.Contains(loc, "error") && !strings.Contains(loc, "fail") {
			return true
		}
	}
	if status >= 200 && status < 300 {
		lower := strings.ToLower(string(body))
		if !hasPasswordForm(body) && (strings.Contains(lower, "logout") || strings.Contains(lower, "sign out") ||
			strings.Contains(lower, "dashboard") || strings.Contains(lower, "welcome") || strings.Contains(lower, "profile")) &&
			!strings.Contains(lower, "invalid") && !strings.Contains(lower, "incorrect") {
			return true
		}
	}
	return false
}

func hasPasswordForm(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, `type="password"`) || strings.Contains(lower, `type='password'`)
}

// parseCurlCommand parses the simple curl reproductions Fal-X stores. It refuses
// flags it cannot replay faithfully (form uploads, output redirection), so a
// verification run never silently sends the wrong request.
func parseCurlCommand(raw string) (replaySpec, bool) {
	raw = strings.TrimSpace(raw)
	idx := strings.Index(raw, "curl ")
	if idx < 0 {
		return replaySpec{}, false
	}
	cmd := raw[idx:]
	for _, sep := range []string{" && ", " ; curl ", ";curl "} {
		if i := strings.Index(cmd, sep); i >= 0 {
			cmd = cmd[:i]
		}
	}
	toks, ok := splitShell(cmd)
	if !ok || len(toks) < 2 || toks[0] != "curl" {
		return replaySpec{}, false
	}
	spec := replaySpec{Method: http.MethodGet, Headers: map[string]string{}}
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		switch t {
		case "-X", "--request":
			if i+1 >= len(toks) {
				return replaySpec{}, false
			}
			i++
			spec.Method = strings.ToUpper(toks[i])
		case "-H", "--header":
			if i+1 >= len(toks) {
				return replaySpec{}, false
			}
			i++
			k, v, ok := strings.Cut(toks[i], ":")
			if !ok || strings.TrimSpace(k) == "" {
				return replaySpec{}, false
			}
			spec.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		case "-d", "--data", "--data-ascii", "--data-binary", "--data-raw":
			if i+1 >= len(toks) {
				return replaySpec{}, false
			}
			i++
			spec.Body = []byte(toks[i])
			if spec.Method == http.MethodGet {
				spec.Method = http.MethodPost
			}
		case "-F", "--form", "-o", "--output", "-w", "--write-out", "-u", "--user":
			return replaySpec{}, false
		default:
			if strings.HasPrefix(t, "-") {
				continue
			}
			if spec.URL == "" {
				spec.URL = t
			}
		}
	}
	if spec.URL == "" {
		return replaySpec{}, false
	}
	if u, err := url.Parse(spec.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return replaySpec{}, false
	}
	return spec, true
}

// splitShell splits a curl command into tokens with single/double quote and
// backslash handling. It refuses unbalanced quotes.
func splitShell(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			inToken = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if ch == '\\' && quote == '"' {
				escaped = true
				continue
			}
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			inToken = true
		case '\\':
			escaped = true
			inToken = true
		case ' ', '\t', '\n', '\r':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if quote != 0 || escaped {
		return nil, false
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, true
}
