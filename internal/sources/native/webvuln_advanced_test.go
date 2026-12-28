package native

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestCacheDeceptionDetectsCachedAuthenticatedContent(t *testing.T) {
	const authedPage = `<html><body><h1>Dashboard</h1><p>Welcome back, private account data.</p><a href="/logout">Log out</a></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/account/falx-cache.css" {
			w.Header().Set("Cache-Control", "public, max-age=120")
			w.Header().Set("X-Cache", "HIT")
			_, _ = w.Write([]byte(authedPage))
			return
		}
		if c, err := r.Cookie("sid"); err != nil || c.Value != "abc" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(authedPage))
	}))
	defer srv.Close()

	w := NewWebVuln()
	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=abc"}}})
	u, _ := url.Parse(srv.URL + "/account")
	body := []byte(authedPage)
	s := &recSink{}
	self := s.Entity(graph.TypeURL, u.String(), u.String())
	if !w.checkCacheDeception(ctx, u, body, http.StatusOK, s, self) {
		t.Fatalf("expected cache deception finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "medium web-cache-deception /account/falx-cache.css") {
		t.Errorf("missing cache deception finding, facts=%+v", s.facts)
	}
}

func TestRequestSmugglingDetectsTwoResponses(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOKHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
	}()
	u, _ := url.Parse("http://" + ln.Addr().String() + "/")
	w := NewWebVuln()
	s := &recSink{}
	self := s.Entity(graph.TypeURL, u.String(), u.String())
	if !w.checkRequestSmuggling(context.Background(), u, s, self) {
		t.Fatalf("expected request smuggling finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "high http-request-smuggling "+u.Host) {
		t.Errorf("missing request smuggling finding, facts=%+v", s.facts)
	}
}

func TestWSDLDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "wsdl" {
			_, _ = w.Write([]byte(`<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:test"></wsdl:definitions>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	w := NewWebVuln()
	s := &recSink{}
	self := s.Entity(graph.TypeURL, u.String(), u.String())
	if !w.checkWSDL(context.Background(), u, s, self) {
		t.Fatalf("expected WSDL finding, facts=%+v", s.facts)
	}
	found := false
	for _, f := range s.facts {
		if f.key == "finding" && strings.Contains(f.value, "exposed-wsdl") {
			found = true
		}
	}
	if !found {
		t.Errorf("missing exposed-wsdl finding, facts=%+v", s.facts)
	}
}

func TestMassAssignmentDetectedOnPrivilegedFields(t *testing.T) {
	var stored string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if v := r.FormValue("role"); v != "" {
				stored = v
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte(`<html><body>` + stored + `</body></html>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/account")
	form := postForm{action: srv.URL + "/account", values: url.Values{"name": {"alice"}}, fields: []formField{{name: "name", typ: "text"}}}
	w := NewWebVuln()
	s := &recSink{}
	self := s.Entity(graph.TypeURL, srv.URL+"/account", srv.URL+"/account")
	w.checkMassAssignment(context.Background(), u, form, []byte(`<html><body>name</body></html>`), s, self)
	if !s.hasFact("finding", "medium mass-assignment role,is_admin,admin,verified,permissions,owner_id") {
		t.Errorf("expected mass assignment finding, facts=%+v", s.facts)
	}
}
