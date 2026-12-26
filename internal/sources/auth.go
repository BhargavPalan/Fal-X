package sources

import (
	"net/http"
	"sort"
	"strings"
)

// Auth is the handful of request headers an authenticated scan carries: session
// cookies, an Authorization token, or any other header the target needs. It is
// applied only to target-facing probes, never to third-party intelligence APIs.
type Auth struct {
	Headers map[string]string
}

// Apply adds the configured headers to req. Header names are applied in sorted
// order so behaviour is deterministic; an existing Cookie header is merged with
// the configured cookies rather than discarded.
func (a *Auth) Apply(req *http.Request) {
	if a == nil || len(a.Headers) == 0 || req == nil {
		return
	}
	keys := make([]string, 0, len(a.Headers))
	for k := range a.Headers {
		if strings.TrimSpace(k) != "" && a.Headers[k] != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := a.Headers[k]
		if strings.EqualFold(k, "Cookie") && req.Header.Get("Cookie") != "" {
			req.Header.Set("Cookie", req.Header.Get("Cookie")+"; "+v)
			continue
		}
		req.Header.Set(k, v)
	}
}

// Header returns the value of a configured header, matched case-insensitively.
func (a *Auth) Header(name string) string {
	if a == nil {
		return ""
	}
	for k, v := range a.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}
