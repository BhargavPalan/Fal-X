package verify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// maxVerifyBody caps how much of a response the checker reads: enough to find a file's
// signature, never the whole file.
const maxVerifyBody = 64 << 10

// NewHTTPChecker returns a Checker backed by the system resolver and a bounded HTTP
// client. It is the real checker the command uses.
func NewHTTPChecker() Checker {
	return &httpChecker{
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // verification re-checks findings on hosts with invalid certificates
			},
		},
		resolver: net.DefaultResolver,
	}
}

type httpChecker struct {
	client   *http.Client
	resolver *net.Resolver
}

// Get fetches a URL read-only, returning a bounded body, the status, and reached=false
// when nothing answered.
func (c *httpChecker) Get(ctx context.Context, rawURL string) ([]byte, int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifyBody))
	return body, resp.StatusCode, true
}

// Request performs a bounded read-only replay request with explicit method,
// headers and body, returning the response headers as well as the body/status.
func (c *httpChecker) Request(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) ([]byte, int, http.Header, bool) {
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, 0, nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, nil, false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifyBody))
	return b, resp.StatusCode, resp.Header, true
}

// Resolves reports whether a host name resolves, treating a clean NXDOMAIN as a
// definite "no" (false, nil) and any other failure as an error.
func (c *httpChecker) Resolves(ctx context.Context, host string) (bool, error) {
	_, err := c.resolver.LookupHost(ctx, host)
	if err == nil {
		return true, nil
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return false, nil // a clean NXDOMAIN is a definite "does not resolve"
	}
	return false, err
}
