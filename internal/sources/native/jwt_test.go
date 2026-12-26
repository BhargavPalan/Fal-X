package native

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func makeHS256JWT(payload map[string]any, secret string) string {
	headerJSON, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	payloadJSON, _ := json.Marshal(payload)
	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func makeAlgNoneJWT(payload map[string]any) string {
	headerJSON, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	payloadJSON, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON) + "."
}

func TestAnalyzeJWTsFindsWeakSecretAndMissingExpiry(t *testing.T) {
	token := makeHS256JWT(map[string]any{"sub": "user-1"}, "secret")
	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{
		"Authorization": "Bearer " + token,
	}}})
	s := &recSink{}
	self := s.Entity(graph.TypeURL, "http://example.test/", "http://example.test/")
	analyzeJWTs(ctx, nil, s, self)
	if !s.hasFact("finding", "high jwt-weak-secret HS256") || !s.hasFact("exposure", "jwt_weak_secret") {
		t.Errorf("expected weak JWT secret finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "low jwt-missing-expiry") {
		t.Errorf("expected missing-expiry finding, facts=%+v", s.facts)
	}
}

func TestAnalyzeJWTsFindsAlgNone(t *testing.T) {
	token := makeAlgNoneJWT(map[string]any{"sub": "user-1", "exp": time.Now().Add(time.Hour).Unix()})
	ctx := context.Background()
	s := &recSink{}
	self := s.Entity(graph.TypeURL, "http://example.test/", "http://example.test/")
	analyzeJWTs(ctx, []byte(`{"token":"`+token+`"}`), s, self)
	if !s.hasFact("finding", "high jwt-alg-none") || !s.hasFact("exposure", "jwt_alg_none") {
		t.Errorf("expected alg:none finding, facts=%+v", s.facts)
	}
	if s.hasFact("finding", "low jwt-missing-expiry") {
		t.Errorf("valid exp token must not be flagged as missing expiry, facts=%+v", s.facts)
	}
}
