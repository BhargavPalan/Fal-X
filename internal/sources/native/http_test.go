package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/scope"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestHTTPProbeRecordsServerAndTitle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.7 (Ubuntu)")
		_, _ = w.Write([]byte("<html><head><title>  Example  Home </title></head></html>"))
	}))
	defer srv.Close()

	p := &HTTPProbe{Client: srv.Client()}
	s := &recSink{}
	self := s.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p.emit(context.Background(), srv.URL, "example.com", self, s); !ok {
		t.Fatal("probe should have succeeded against the test server")
	}

	var gotServer, gotTitle, gotStatus bool
	for _, f := range s.facts {
		switch {
		case f.key == "server" && f.value == "Apache/2.4.7 (Ubuntu)":
			gotServer = true
		case f.key == "title" && f.value == "Example Home": // whitespace collapsed
			gotTitle = true
		case f.key == "status" && f.value == "200":
			gotStatus = true
		}
	}
	if !gotServer {
		t.Errorf("expected server fact, got %+v", s.facts)
	}
	if !gotTitle {
		t.Errorf("expected collapsed title fact, got %+v", s.facts)
	}
	if !gotStatus {
		t.Errorf("expected status fact, got %+v", s.facts)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL) {
		t.Errorf("expected a url entity, got %+v", s.entities)
	}
}

func TestHTTPProbeRecordsTechAndSecurityHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		//nolint:gosec // fixture: a deliberately plain cookie whose value must not be stored
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "secret-session-token"})
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	p := &HTTPProbe{Client: srv.Client()}
	s := &recSink{}
	self := s.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p.emit(context.Background(), srv.URL, "example.com", self, s); !ok {
		t.Fatal("probe should have succeeded")
	}

	if !s.hasFact("tech", "PHP/8.1.2") {
		t.Errorf("expected X-Powered-By recorded as tech evidence, facts=%+v", s.facts)
	}
	if !s.hasFact("tech", "PHP") {
		t.Errorf("expected the PHPSESSID cookie mapped to PHP, facts=%+v", s.facts)
	}
	if !s.hasFact("sec_header", "Strict-Transport-Security") {
		t.Errorf("expected the HSTS header recorded as posture, facts=%+v", s.facts)
	}
	if !s.hasFact("content_type", "text/html; charset=utf-8") {
		t.Errorf("expected content_type fact, facts=%+v", s.facts)
	}
	// A cookie value may be a session secret and must never be stored.
	for _, f := range s.facts {
		if strings.Contains(f.value, "secret-session-token") {
			t.Errorf("cookie value leaked into a fact: %+v", f)
		}
	}
}

func TestHTTPProbeFlagsUnsafeSessionCookies(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		//nolint:gosec // fixture: deliberately missing Secure/HttpOnly to test detection
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "session-value", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark", Path: "/"}) //nolint:gosec // plain-HTTP test fixture
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	p := &HTTPProbe{Client: srv.Client()}
	s := &recSink{}
	self := s.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p.emit(context.Background(), srv.URL, "example.com", self, s); !ok {
		t.Fatal("probe should have succeeded")
	}
	if !s.hasFact("finding", "low cookie-missing-httponly PHPSESSID") {
		t.Errorf("expected missing HttpOnly finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "low cookie-missing-secure PHPSESSID") {
		t.Errorf("expected missing Secure finding for HTTPS response, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "cookie_flags") {
		t.Errorf("expected cookie_flags exposure, facts=%+v", s.facts)
	}
	for _, f := range s.facts {
		if strings.Contains(f.value, "session-value") {
			t.Errorf("cookie value leaked into a fact: %+v", f)
		}
		if strings.Contains(f.value, "theme") {
			t.Errorf("non-session preference cookie must not be flagged: %+v", f)
		}
	}
}

func TestHTTPProbeAcceptsHardenedSessionCookie(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "v", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	p := &HTTPProbe{Client: srv.Client()}
	s := &recSink{}
	self := s.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p.emit(context.Background(), srv.URL, "example.com", self, s); !ok {
		t.Fatal("probe should have succeeded")
	}
	for _, f := range s.facts {
		if strings.HasPrefix(f.value, "low cookie-missing") {
			t.Errorf("hardened cookie should produce no cookie finding: %+v", f)
		}
	}
}

func TestHTTPProbeFlagsMissingSecurityHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>Plain</title></head><body>hi</body></html>"))
	}))
	defer srv.Close()
	p := &HTTPProbe{Client: srv.Client()}
	s := &recSink{}
	self := s.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p.emit(context.Background(), srv.URL, "example.com", self, s); !ok {
		t.Fatal("probe failed")
	}
	found := false
	for _, f := range s.facts {
		if f.key == "finding" && strings.HasPrefix(f.value, "low missing-security-headers ") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected missing-security-headers finding, facts=%+v", s.facts)
	}

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = w.Write([]byte("<html><head><title>Hardened</title></head></html>"))
	}))
	defer srv2.Close()
	p2 := &HTTPProbe{Client: srv2.Client()}
	s2 := &recSink{}
	self2 := s2.Entity(graph.TypeHost, "example.com", "example.com")
	if ok := p2.emit(context.Background(), srv2.URL, "example.com", self2, s2); !ok {
		t.Fatal("probe failed")
	}
	for _, f := range s2.facts {
		if f.key == "finding" && strings.HasPrefix(f.value, "low missing-security-headers") {
			t.Errorf("hardened page should not be flagged: %+v", f)
		}
	}
}

func TestProbeClientAcceptsSelfSignedTLS(t *testing.T) {
	// httptest.NewTLSServer uses a self-signed certificate on 127.0.0.1; the probe
	// clients must still inspect it, just as they inspect a real host with a
	// broken certificate.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	c := NewCORS()
	s := &recSink{}
	if err := c.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("exposure", "cors_reflect_credentials") {
		t.Errorf("self-signed TLS host was skipped, facts=%+v", s.facts)
	}
}

func TestProbeClientAppliesAuthFromContext(t *testing.T) {
	var gotAuth, gotCookie bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization") == "Bearer token"
		gotCookie = r.Header.Get("Cookie") == "session=xyz"
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{
		"Authorization": "Bearer token",
		"Cookie":        "session=xyz",
	}}})
	c := NewWebCrawl()
	if err := c.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, &recSink{}); err != nil {
		t.Fatal(err)
	}
	if !gotAuth || !gotCookie {
		t.Errorf("probe did not send auth headers: auth=%v cookie=%v", gotAuth, gotCookie)
	}
}

func TestProbeClientStopsOutOfScopeRedirect(t *testing.T) {
	var followed bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secret" {
			followed = true
			_, _ = w.Write([]byte("secret"))
			return
		}
		http.Redirect(w, r, srv.URL+"/secret", http.StatusFound)
	}))
	defer srv.Close()

	// Allow only example.com, so a redirect to the 127.0.0.1 test server must not
	// be followed even though the initial probe reached it.
	policy, err := scope.Parse([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := sources.WithEnv(context.Background(), sources.Env{Scope: policy})
	c := newProbeClient(5 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302 at the blocked redirect", resp.StatusCode)
	}
	if followed {
		t.Error("probe client followed a redirect outside scope")
	}
}

func TestHTTPProbeUnreachableIsNotError(t *testing.T) {
	p := NewHTTPProbe()
	s := &recSink{}
	// Nothing listens here; Collect must return nil (a source failure is not fatal).
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: "127.0.0.1:1"}, s); err != nil {
		t.Errorf("unreachable host should not be an error, got %v", err)
	}
}
