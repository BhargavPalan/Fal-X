package sources

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// logoutPath matches URLs that end the current session. Sending the scan's
// authenticated cookies to one of these would log the scanner out mid-run and
// blind every later authenticated request.
var logoutPath = regexp.MustCompile(`(?i)(^|/)(log-?out|sign-?out|log-?off|sign-?off)(\.|/|$)`)

// IsLogoutURL reports whether raw points at a session-ending endpoint. Callers
// use it to keep authenticated requests from logging the scan out.
func IsLogoutURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Path != "" && logoutPath.MatchString(u.Path)
}

// Auth is the handful of request headers an authenticated scan carries: session
// cookies, an Authorization token, or any other header the target needs. It is
// applied only to target-facing probes, never to third-party intelligence APIs.
// Persona is a named session used to compare authorization decisions across
// roles in the authorization matrix checks.
type Persona struct {
	Name string
	Auth *Auth
}

type Auth struct {
	Headers map[string]string

	mu          sync.RWMutex
	refresh     func() (map[string]string, error)
	lastRefresh time.Time
}

// SetRefresh registers a callback that performs the login again and returns a
// fresh header set. It is used when the target answers 401/403 mid-scan so a
// short-lived session does not blind the rest of the scan.
func (a *Auth) SetRefresh(fn func() (map[string]string, error)) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.refresh = fn
	a.mu.Unlock()
}

// Refresh re-authenticates if a session refresh is configured and the cooldown
// has elapsed. It reports whether the headers were replaced.
func (a *Auth) Refresh() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	fn := a.refresh
	last := a.lastRefresh
	if fn == nil || time.Since(last) < 10*time.Second {
		a.mu.Unlock()
		return false
	}
	a.lastRefresh = time.Now()
	a.mu.Unlock()
	fresh, err := fn()
	if err != nil || len(fresh) == 0 {
		return false
	}
	a.mu.Lock()
	a.Headers = fresh
	a.mu.Unlock()
	return true
}

// Apply adds the configured headers to req. Header names are applied in sorted
// order so behaviour is deterministic; an existing Cookie header is merged with
// the configured cookies rather than discarded.
func (a *Auth) Apply(req *http.Request) {
	if a == nil || req == nil {
		return
	}
	if req.URL != nil && IsLogoutURL(req.URL.String()) {
		return
	}
	headers := a.snapshot()
	keys := make([]string, 0, len(headers))
	for k := range headers {
		if strings.TrimSpace(k) != "" && headers[k] != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := headers[k]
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
	a.mu.RLock()
	defer a.mu.RUnlock()
	for k, v := range a.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func (a *Auth) snapshot() map[string]string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make(map[string]string, len(a.Headers))
	for k, v := range a.Headers {
		out[k] = v
	}
	return out
}
