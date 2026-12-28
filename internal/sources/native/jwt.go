package native

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

var weakJWTSecrets = []string{
	"secret", "secretkey", "password", "changeme", "supersecret", "your-256-bit-secret",
	"jwt_secret", "jwtsecret", "jwt-secret", "s3cr3t", "admin", "test", "key", "private",
	"vampi", "dvga", "mysecret", "my-secret", "development", "dev", "123456", "12345678",
	"qwerty", "letmein", "welcome", "iloveyou", "password123", "admin123", "test123",
	"root", "toor", "guest", "demo", "default", "token", "auth", "authsecret",
	"auth-secret", "access_secret", "access-secret", "my_secret_key", "mysecretkey",
	"supersecretkey", "super-secret", "jwt-secret-key", "jwt_secret_key", "your-secret-key",
	"your-secret", "signing-key", "signingkey", "private-key", "privatekey", "keyboard cat",
	"shhhhh", "changeme123", "secret123", "secret-key", "app-secret", "app_secret",
	"api-secret", "api_secret", "development-secret", "production-secret", "prod-secret",
	"staging-secret", "local-secret", "juice-shop", "nodegoat", "webgoat",
}

// collectJWTs returns JWTs found in a response body and the run's auth header.
func collectJWTs(ctx context.Context, body []byte) []string {
	tokens := jwtRe.FindAllString(string(body), -1)
	if env := sources.EnvFromContext(ctx); env.Auth != nil {
		if auth := strings.TrimSpace(env.Auth.Header("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			if tok := strings.TrimSpace(auth[len("Bearer "):]); jwtRe.MatchString(tok) {
				tokens = append(tokens, tok)
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, token := range tokens {
		if token != "" && !seen[token] {
			seen[token] = true
			out = append(out, token)
		}
	}
	return out
}

// analyzeJWTs reports offline JWT weaknesses found in a response body.
func analyzeJWTs(ctx context.Context, body []byte, sink sources.Sink, self graph.Ref) {
	for _, token := range collectJWTs(ctx, body) {
		reportJWT(token, sink, self)
	}
}

// analyzeJWTs runs once per token in a WebVuln instance, so a captured auth
// token is not reported again on every page the scan visits.
func (w *WebVuln) analyzeJWTs(ctx context.Context, body []byte, sink sources.Sink, self graph.Ref) {
	for _, token := range collectJWTs(ctx, body) {
		w.jwtMu.Lock()
		if w.jwtSeen == nil {
			w.jwtSeen = map[string]bool{}
		}
		if w.jwtSeen[token] {
			w.jwtMu.Unlock()
			continue
		}
		w.jwtSeen[token] = true
		w.jwtMu.Unlock()
		reportJWT(token, sink, self)
	}
}

// reportJWT checks offline properties only: alg:none, weak HMAC secrets and
// expiry metadata.
func reportJWT(token string, sink sources.Sink, self graph.Ref) {
	header, payload, alg, ok := decodeJWT(token)
	if !ok {
		return
	}
	if header != nil {
		if _, hasJKU := header["jku"]; hasJKU {
			recordWebFinding(sink, self, "medium jwt-external-key-url", "jwt_issue",
				"JWT header contains jku (remote key URL), which can allow attacker-controlled key injection if trusted", "", 0.75)
		}
		if _, hasX5U := header["x5u"]; hasX5U {
			recordWebFinding(sink, self, "medium jwt-external-key-url", "jwt_issue",
				"JWT header contains x5u (remote certificate URL), which can allow attacker-controlled key injection if trusted", "", 0.75)
		}
		if exp, hasExp := jwtExp(payload); hasExp && exp > time.Now().Add(365*24*time.Hour).Unix() {
			recordWebFinding(sink, self, "low jwt-long-expiry", "jwt_issue",
				"decoded JWT expiry is more than one year in the future", "", 0.7)
		}
	}
	if strings.EqualFold(alg, "none") {
		recordWebFinding(sink, self, "high jwt-alg-none", "jwt_alg_none",
			"decoded JWT header declares alg:none", "", 0.9)
	} else if alg == "HS256" || alg == "HS384" || alg == "HS512" {
		if secret, ok := weakJWTSecret(token, alg); ok {
			recordWebFinding(sink, self, "high jwt-weak-secret "+alg, "jwt_weak_secret",
				"JWT signature matched built-in weak secret "+strconvQuote(secret), "", 0.9)
		}
	}
	if exp, hasExp := jwtExp(payload); !hasExp {
		recordWebFinding(sink, self, "low jwt-missing-expiry", "jwt_issue",
			"decoded JWT payload has no exp claim", "", 0.7)
	} else if exp > 0 && exp < time.Now().Unix() {
		recordWebFinding(sink, self, "low jwt-expired", "jwt_issue",
			"decoded JWT exp "+strconv.FormatInt(exp, 10)+" is in the past", "", 0.7)
	}
}

func decodeJWT(token string) (header, payload map[string]any, alg string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, "", false
	}
	headBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(headBytes, &header) != nil {
		return nil, nil, "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, "", false
	}
	_ = json.Unmarshal(payloadBytes, &payload)
	alg, _ = header["alg"].(string)
	return header, payload, alg, true
}

func weakJWTSecret(token, alg string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", false
	}
	signingInput := parts[0] + "." + parts[1]
	var newHash func() hash.Hash
	switch alg {
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	default:
		newHash = sha256.New
	}
	for _, secret := range weakJWTSecrets {
		mac := hmac.New(newHash, []byte(secret))
		_, _ = mac.Write([]byte(signingInput))
		if hmac.Equal(sig, mac.Sum(nil)) {
			return secret, true
		}
	}
	return "", false
}

func jwtExp(payload map[string]any) (int64, bool) {
	if payload == nil {
		return 0, false
	}
	raw, ok := payload["exp"]
	if !ok {
		return 0, false
	}
	switch v := raw.(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		return 0, false
	}
	return 0, false
}
