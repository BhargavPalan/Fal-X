package native

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// newProbeClient returns the HTTP client used for probes of the target itself.
// Certificate verification is deliberately off: a host with an expired or
// self-signed certificate still serves content worth inspecting, and refusing to
// look would blind every web probe to the hosts most likely to be misconfigured.
func newProbeClient(timeout time.Duration) *http.Client {
	base := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // recon inspects hosts with invalid certificates on purpose
	}
	c := &http.Client{Timeout: timeout, Transport: &authTransport{base: base}}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if env := sources.EnvFromContext(req.Context()); env.Scope != nil &&
			!env.Scope.Allows(graph.TypeURL, req.URL.String()) {
			// Stop at the redirect instead of following the client off the
			// allowlisted scope; the caller records the 3xx and Location.
			return http.ErrUseLastResponse
		}
		return nil
	}
	return c
}

// authTransport injects the run's authentication headers into target-facing
// requests only. The headers come from the source environment on the request
// context, so third-party API clients that do not use this transport never see
// the target's session credentials.
type authTransport struct {
	base http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	env := sources.EnvFromContext(req.Context())
	if env.Throttle != nil {
		if err := env.Throttle.Wait(req.Context()); err != nil {
			return nil, err
		}
	}
	if env.Auth != nil {
		clone := req.Clone(req.Context())
		env.Auth.Apply(clone)
		req = clone
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	start := time.Now()
	resp, err := base.RoundTrip(req)
	rtt := time.Since(start)
	if env.Throttle != nil && err == nil {
		env.Throttle.Observe(resp.StatusCode, rtt)
	}
	if err == nil && resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && env.Auth != nil {
		// A rejected session likely expired; refresh in the background path so
		// subsequent requests carry new credentials. The current response is
		// returned as-is and the next call benefits from the new headers.
		env.Auth.Refresh()
	}
	return resp, err
}

// matchesPlatformSuffix reports whether target belongs to a platform named by suffix.
// A dotted suffix matches only at a label boundary, so example.github.io matches but
// github.io.example.com does not; a dotless fragment such as "s3-website" matches a
// label prefix, covering regional bucket hostnames.
func matchesPlatformSuffix(target, suffix string) bool {
	if strings.Contains(suffix, ".") {
		return target == suffix || strings.HasSuffix(target, "."+suffix)
	}
	for label := range strings.SplitSeq(target, ".") {
		if strings.HasPrefix(label, suffix) {
			return true
		}
	}
	return false
}

// maxBody bounds a response read, so a hostile or huge endpoint cannot exhaust
// memory. Certificate-transparency results for a large estate can be tens of MB,
// so the cap is generous.
const maxBody = 64 << 20

// Doer is the subset of *http.Client the native HTTP sources need, so they can be
// tested against an httptest server or a fake.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// readBounded reads at most n bytes from r, discarding the rest, so a hostile or large
// response cannot exhaust memory.
func readBounded(r io.Reader, n int64) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, n))
	return b
}

// parseWebURL parses a value and reports whether it is a usable http(s) URL.
func parseWebURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, false
	}
	return u, true
}

// httpGet issues one GET and returns the body (bounded by maxBody) and the status.
func httpGet(ctx context.Context, client Doer, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "fal-x")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return body, resp.StatusCode, err
}

// getBody issues a GET, retrying transient failures (a transport error or a 5xx)
// with a short linear backoff. Third-party endpoints like crt.sh return 502 under
// load often enough that one attempt is unreliable. A 4xx is returned immediately,
// since retrying it would not help.
func getBody(ctx context.Context, client Doer, url string, attempts int) ([]byte, error) {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(i) * 500 * time.Millisecond):
			}
		}
		body, status, err := httpGet(ctx, client, url)
		switch {
		case err != nil:
			lastErr = err
		case status == http.StatusOK:
			return body, nil
		case status >= 500:
			lastErr = fmt.Errorf("GET %s: status %d", url, status)
		default:
			return nil, fmt.Errorf("GET %s: status %d", url, status)
		}
	}
	return nil, lastErr
}
