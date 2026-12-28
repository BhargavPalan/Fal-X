package native

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestWebVulnJSONAuthInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/login" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		user := body["username"]
		ok := false
		if m, isMap := user.(map[string]any); isMap {
			_, ok = m["$ne"]
		}
		if s, isString := user.(string); isString && strings.Contains(s, "'") {
			ok = true
		}
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authentication":{"token":"jwt-token-123456"}}`))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/api/login"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high sql-injection username") {
		t.Errorf("expected JSON SQLi finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "high nosql-injection username") {
		t.Errorf("expected JSON NoSQLi finding, facts=%+v", s.facts)
	}
}

func TestWebVulnBlindSQLi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "SLEEP") {
			time.Sleep(1500 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/search?q=hello"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high sql-injection-blind q") {
		t.Errorf("expected blind SQLi finding, facts=%+v", s.facts)
	}
}

func TestWebVulnCrossUserDifferentialIDOR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users/1" {
			http.NotFound(w, r)
			return
		}
		c, err := r.Cookie("sid")
		if err != nil || (c.Value != "userA" && c.Value != "userB") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Both users can read object 1.
		_, _ = w.Write([]byte("<html><head><title>User 1</title></head><body>user 1 private profile data</body></html>"))
	}))
	defer srv.Close()
	ctx := sources.WithEnv(context.Background(), sources.Env{
		Auth:  &sources.Auth{Headers: map[string]string{"Cookie": "sid=userA"}},
		Auth2: &sources.Auth{Headers: map[string]string{"Cookie": "sid=userB"}},
	})
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/users/1"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high idor-cross-user /users/1") {
		t.Errorf("expected cross-user IDOR finding, facts=%+v", s.facts)
	}
}

func TestWebVulnQueryIDOR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("sid")
		if cookie == nil || cookie.Value != "abc" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id := r.URL.Query().Get("id")
		_, _ = w.Write([]byte("<html><head><title>Order " + id + "</title></head><body>order " + id + " private details</body></html>")) //nolint:gosec // intentionally reflected IDOR fixture
	}))
	defer srv.Close()
	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=abc"}}})
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/order?id=1"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium idor id:1->2") {
		t.Errorf("expected query IDOR finding, facts=%+v", s.facts)
	}
}

func TestWebVulnAuthBypassAndIDOR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		cookie, _ := r.Cookie("sid")
		authed := cookie != nil && cookie.Value == "abc"
		switch r.URL.Path {
		case "/login":
			_, _ = w.Write([]byte(`<html><head><title>Login</title></head><body><form method="post"><input type="password" name="password"></form></body></html>`))
		case "/admin":
			_, _ = w.Write([]byte(`<html><head><title>Admin</title></head><body>admin dashboard secret settings</body></html>`))
		case "/users/1", "/users/2":
			if !authed {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			which := "one"
			id := "1"
			if strings.HasSuffix(r.URL.Path, "/2") {
				which, id = "two", "2"
			}
			_, _ = w.Write([]byte(`<html><head><title>User ` + id + `</title></head><body>user ` + which + ` private data</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=abc"}}})
	wv := NewWebVuln()

	s := &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/admin"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium authentication-bypass /admin") {
		t.Errorf("expected authentication-bypass finding, facts=%+v", s.facts)
	}

	s = &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/users/1"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium idor 1->2") {
		t.Errorf("expected IDOR finding, facts=%+v", s.facts)
	}
}
