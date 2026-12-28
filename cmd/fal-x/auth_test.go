package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestAuthBuildHeaderAndCookie(t *testing.T) {
	a := &authFlags{headers: multiFlag{"Authorization: Bearer tok", "X-Test: 1"}, cookie: "sid=abc"}
	got, err := a.build(context.Background(), sources.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Header("authorization") != "Bearer tok" || got.Header("X-Test") != "1" || got.Header("Cookie") != "sid=abc" {
		t.Errorf("auth headers = %+v", got.Headers)
	}
	if _, err := (&authFlags{headers: multiFlag{"bad-header"}}).build(context.Background(), sources.Env{}); exitCode(err) != logging.StatusUsage {
		t.Errorf("malformed header should be a usage error, got %v", err)
	}
}

func TestAuthBuildPerformsFormLoginWithCSRF(t *testing.T) {
	var gotUser, gotPass, gotToken, gotSubmit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`<html><form method="post" action="/session">
					<input type="hidden" name="csrf_token" value="tok-123">
					<input name="user"><input name="pass" type="password">
					<input type="submit" name="Login" value="Login"></form></html>`))
				return
			}
			http.Error(w, "no", http.StatusMethodNotAllowed)
		case "/session":
			_ = r.ParseForm()
			gotUser, gotPass, gotToken, gotSubmit = r.FormValue("user"), r.FormValue("pass"), r.FormValue("csrf_token"), r.FormValue("Login")
			if gotUser != "alice" || gotPass != "s3cret" || gotToken != "tok-123" || gotSubmit != "Login" {
				http.Error(w, "bad credentials", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "sess-xyz", Path: "/"}) //nolint:gosec // plain-HTTP test fixture
			http.Redirect(w, r, "/home", http.StatusFound)
		case "/home":
			if c, err := r.Cookie("session"); err != nil || c.Value != "sess-xyz" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := &authFlags{loginURL: srv.URL + "/login", user: "alice", pass: "s3cret", userField: "user", passField: "pass", cookie: "pref=1"}
	auth, err := a.build(context.Background(), sources.Env{})
	if err != nil {
		t.Fatal(err)
	}
	cookie := auth.Header("Cookie")
	if !strings.Contains(cookie, "session=sess-xyz") || !strings.Contains(cookie, "pref=1") {
		t.Errorf("login cookies = %q, want session and pre-existing cookie", cookie)
	}
	if gotUser != "alice" || gotPass != "s3cret" || gotToken != "tok-123" || gotSubmit != "Login" {
		t.Errorf("form posted user=%q pass=%q csrf=%q submit=%q", gotUser, gotPass, gotToken, gotSubmit)
	}
}

func TestAuthLoginCollectsContextPathCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/login":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`<form method="post" action="/app/login"><input name="username"><input name="password" type="password"></form>`))
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") != "alice" || r.FormValue("password") != "secret" {
				http.Error(w, "bad", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "scoped", Path: "/app"}) //nolint:gosec // plain-HTTP test fixture
			http.Redirect(w, r, "/app/home", http.StatusFound)
		case "/app/home":
			_, _ = w.Write([]byte("home"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	a := &authFlags{loginURL: srv.URL + "/app/login", user: "alice", pass: "secret", userField: "username", passField: "password"}
	auth, err := a.build(context.Background(), sources.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if got := auth.Header("Cookie"); !strings.Contains(got, "JSESSIONID=scoped") {
		t.Errorf("context-path cookie missing: %q", got)
	}
}

func TestAuthBuildJSONLoginCapturesTokenAndFallsBackToEmail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/login" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["email"] != "alice@example.test" || body["password"] != "s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "sess-json", Path: "/"}) //nolint:gosec // plain-HTTP test fixture
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authentication":{"token":"jwt-token-123456"}}`))
	}))
	defer srv.Close()

	a := &authFlags{loginURL: srv.URL + "/api/login", user: "alice@example.test", pass: "s3cret", userField: "username", passField: "password"}
	auth, err := a.build(context.Background(), sources.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if got := auth.Header("Authorization"); got != "Bearer jwt-token-123456" {
		t.Errorf("Authorization = %q, want Bearer token", got)
	}
	if got := auth.Header("Cookie"); !strings.Contains(got, "session=sess-json") {
		t.Errorf("JSON login cookie missing: %q", got)
	}
}

func TestAuthBuildRefreshRenewsExpiredSession(t *testing.T) {
	var session string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<form method="post" action="/login"><input name="username"><input name="password" type="password"></form>`))
			return
		}
		_ = r.ParseForm()
		if r.FormValue("username") != "alice" || r.FormValue("password") != "secret" {
			http.Error(w, "bad", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: session, Path: "/"}) //nolint:gosec // plain-HTTP test fixture
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	session = "s1"
	a := &authFlags{loginURL: srv.URL + "/login", user: "alice", pass: "secret", userField: "username", passField: "password"}
	auth, err := a.build(context.Background(), sources.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auth.Header("Cookie"), "session=s1") {
		t.Fatalf("initial cookie = %q", auth.Header("Cookie"))
	}
	session = "s2"
	if !auth.Refresh() {
		t.Fatal("Refresh returned false")
	}
	if got := auth.Header("Cookie"); !strings.Contains(got, "session=s2") {
		t.Errorf("refreshed cookie = %q, want session=s2", got)
	}
	if auth.Refresh() {
		t.Error("consecutive Refresh inside cooldown should be skipped")
	}
}

func TestAuthBuildLoginNeedsCredentials(t *testing.T) {
	a := &authFlags{loginURL: "http://127.0.0.1:1/login"}
	t.Setenv("FALX_LOGIN_USER", "")
	t.Setenv("FALX_LOGIN_PASS", "")
	if _, err := a.build(context.Background(), sources.Env{}); exitCode(err) != logging.StatusUsage {
		t.Errorf("missing login credentials should be a usage error, got %v", err)
	}
}
