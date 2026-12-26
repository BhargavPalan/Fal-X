package main

import (
	"context"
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
	var gotUser, gotPass, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`<html><form method="post" action="/session">
					<input type="hidden" name="csrf_token" value="tok-123">
					<input name="user"><input name="pass" type="password"></form></html>`))
				return
			}
			http.Error(w, "no", http.StatusMethodNotAllowed)
		case "/session":
			_ = r.ParseForm()
			gotUser, gotPass, gotToken = r.FormValue("user"), r.FormValue("pass"), r.FormValue("csrf_token")
			if gotUser != "alice" || gotPass != "s3cret" || gotToken != "tok-123" {
				http.Error(w, "bad credentials", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "sess-xyz", Path: "/"})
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
	if gotUser != "alice" || gotPass != "s3cret" || gotToken != "tok-123" {
		t.Errorf("form posted user=%q pass=%q csrf=%q", gotUser, gotPass, gotToken)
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
