package native

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestWebVulnJWTTamperAlgNoneAccepted(t *testing.T) {
	token := makeHS256JWT(map[string]any{"sub": "u1", "role": "user"}, "secret")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		tok := strings.TrimPrefix(auth, "Bearer ")
		_, payload, alg, ok := decodeJWT(tok)
		if !ok {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		if strings.EqualFold(alg, "none") && payload["role"] == "admin" {
			_, _ = w.Write([]byte("<html><head><title>Admin</title></head><body>admin panel secret</body></html>"))
			return
		}
		if alg == "HS256" && payload["role"] == "user" {
			_, _ = w.Write([]byte("<html><head><title>Admin</title></head><body>admin panel secret</body></html>"))
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{
		"Authorization": "Bearer " + token,
	}}})
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/admin"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high jwt-alg-none-accepted") {
		t.Errorf("expected alg:none acceptance finding, facts=%+v", s.facts)
	}
}

func TestWebVulnJWTTamperWeakSecretAccepted(t *testing.T) {
	token := makeHS256JWT(map[string]any{"sub": "u1", "role": "user"}, "secret")
	verify := func(tok string) bool {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return false
		}
		mac := hmac.New(sha256.New, []byte("secret"))
		_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
			return false
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return false
		}
		var payload map[string]any
		if json.Unmarshal(payloadBytes, &payload) != nil {
			return false
		}
		return payload["role"] == "admin" || payload["role"] == "user"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		if verify(strings.TrimPrefix(auth, "Bearer ")) {
			_, _ = w.Write([]byte("<html><head><title>Admin</title></head><body>admin panel secret</body></html>"))
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{
		"Authorization": "Bearer " + token,
	}}})
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/admin"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high jwt-tamper-accepted") {
		t.Errorf("expected JWT tamper acceptance finding, facts=%+v", s.facts)
	}
}
