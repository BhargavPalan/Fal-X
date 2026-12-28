package native

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

var (
	blindSQLiParamRe = regexp.MustCompile(`(?i)^(id|uid|user|userid|user_id|username|search|q|query|name|email|category|cat|product|item|page|sort|filter|where|select|title|account|order|debug|type|mode)$`)
	idorParamRe      = regexp.MustCompile(`(?i)^(id|uid|userid|user_id|user|account|account_id|accountid|order|order_id|orderid|profile|profile_id|document|document_id|file|file_id|record|record_id|invoice|invoice_id|item|item_id|allocation|allocation_id)$`)
	jsonAuthPathRe   = regexp.MustCompile(`(?i)(^|/)(login|signin|sign-in|sign_in|auth|token|session)(/|\.|$)`)
	authPagePathRe   = regexp.MustCompile(`(?i)(^|/)(login|log-in|signin|sign-in|sign_in|logout|signout|sign-out|register|signup|sign-up|auth)(/|\.|$)`)
	sensitivePageRe  = regexp.MustCompile(`(?i)(^|/)(admin|dashboard|profile|account|settings|me|orders?|billing|internal|private|manage|allocations?)(/|\.|$)`)
	idorPathRe       = regexp.MustCompile(`(?i)(^|/)(users?|accounts?|profiles?|orders?|invoices?|documents?|files?|records?|allocations?|admin)(/|$)`)
	numericPathRe    = regexp.MustCompile(`/(\d+)(/|$)`)
	failureWordsRe   = regexp.MustCompile(`(?i)(invalid|incorrect|failed|failure|unauthorized|denied|wrong|not found|does not exist)`)
	authTokenKeys    = map[string]bool{
		"token": true, "access_token": true, "accesstoken": true, "access-token": true,
		"jwt": true, "auth_token": true, "authtoken": true, "id_token": true,
		"session_token": true, "sessiontoken": true,
	}
)

// checkBlindSQLi uses bounded time-delay payloads to catch injection where the
// page does not echo a database error. A control request filters out endpoints
// that are naturally slow.
func (w *WebVuln) checkBlindSQLi(ctx context.Context, u *url.URL, name string, sink sources.Sink, self graph.Ref) bool {
	start := time.Now()
	if _, _, _, ok := w.get(ctx, withParam(u, name, "falx1")); !ok {
		return false
	}
	control := time.Since(start)
	if control > 800*time.Millisecond {
		return false
	}
	for _, payload := range []string{
		"falx' AND SLEEP(1.4)-- -",
		"falx';SELECT pg_sleep(1.4)--",
		"falx' AND (SELECT 1 FROM pg_sleep(1.4))=1-- -",
		"falx';WAITFOR DELAY '0:0:1.4'-- -",
		"falx' AND 1=DBMS_LOCK.SLEEP(1.4)-- -",
	} {
		probeURL := withParam(u, name, payload)
		start = time.Now()
		_, status, _, ok := w.get(ctx, probeURL)
		elapsed := time.Since(start)
		if ok && status > 0 && elapsed >= 1200*time.Millisecond && elapsed >= control+800*time.Millisecond {
			recordWebFinding(sink, self, "high sql-injection-blind "+name, "sql_injection",
				"payload delayed the response by "+elapsed.Round(time.Millisecond).String()+" (control "+control.Round(time.Millisecond).String()+")",
				"curl -sSk -o /dev/null -w '%{time_total}' '"+probeURL+"'", 0.8)
			return true
		}
	}
	return false
}

// checkBooleanSQLi confirms boolean-based blind injection by comparing a true
// condition, a false condition and a benign control value. It requires stable
// responses, no literal reflection of the payload, and a true response matching
// the control while the false response differs materially.
func (w *WebVuln) checkBooleanSQLi(ctx context.Context, u *url.URL, name string, sink sources.Sink, self graph.Ref) bool {
	control, cStatus, _, ok := w.get(ctx, withParam(u, name, "1"))
	if !ok || cStatus < 200 || cStatus >= 400 {
		return false
	}
	ctrlNorm := normalizeSQLBody(control)
	if ctrlNorm == "" {
		return false
	}
	pairs := [][2]string{
		{"1' AND '1'='1", "1' AND '1'='2"},
		{"1 AND 1=1", "1 AND 1=2"},
		{"1) AND 1=1-- -", "1) AND 1=2-- -"},
	}
	for _, p := range pairs {
		tURL, fURL := withParam(u, name, p[0]), withParam(u, name, p[1])
		tBody, tStatus, _, okT := w.get(ctx, tURL)
		fBody, fStatus, _, okF := w.get(ctx, fURL)
		if !okT || !okF || tStatus < 200 || tStatus >= 400 || tStatus != fStatus {
			continue
		}
		if bytes.Contains(tBody, []byte(p[0])) || bytes.Contains(fBody, []byte(p[1])) {
			continue // literal reflection is not evidence of SQL evaluation
		}
		tn, fn := normalizeSQLBody(tBody), normalizeSQLBody(fBody)
		if tn == "" || fn == "" || tn == fn || tn != ctrlNorm {
			continue
		}
		t2, t2Status, _, okT2 := w.get(ctx, tURL)
		f2, f2Status, _, okF2 := w.get(ctx, fURL)
		if !okT2 || !okF2 || t2Status != tStatus || f2Status != fStatus {
			continue
		}
		if normalizeSQLBody(t2) != tn || normalizeSQLBody(f2) != fn {
			continue
		}
		recordWebFinding(sink, self, "high sql-injection-boolean "+name, "sql_injection",
			"true payload "+p[0]+" matched control while false payload "+p[1]+" returned a materially different stable response",
			"curl -sSk '"+tURL+"' ; curl -sSk '"+fURL+"'", 0.8)
		return true
	}
	return false
}

var dynamicSQLTokenRe = regexp.MustCompile(`[A-Za-z0-9_\-]{16,}|\d+`)

// normalizeSQLBody masks long tokens, identifiers and numbers so a boolean
// comparison is not fooled by rotating CSRF nonces or timestamps.
func normalizeSQLBody(body []byte) string {
	s := strings.TrimSpace(string(body))
	if s == "" {
		return ""
	}
	return dynamicSQLTokenRe.ReplaceAllString(s, "#")
}

// probeJSONAuthInjection tests login-like endpoints with JSON NoSQL operator
// payloads and common SQLi login payloads. An error-free response is only
// reported when it looks like a successful login (token, session redirect or
// a different non-error response after a failed baseline).
func (w *WebVuln) probeJSONAuthInjection(ctx context.Context, u *url.URL, sink sources.Sink, self graph.Ref) {
	if !jsonAuthPathRe.MatchString(u.Path) {
		return
	}
	pairs := [][2]string{{"username", "password"}, {"email", "password"}, {"userName", "password"}}
	sqliFound, nosqlFound := false, false
	for _, pair := range pairs {
		if sqliFound && nosqlFound {
			return
		}
		baseBody, baseStatus, baseCT, _, ok := w.postJSON(ctx, u.String(), map[string]any{
			pair[0]: "falx_invalid_user_6e4b2a", pair[1]: "falx_invalid_pass_6e4b2a",
		})
		if !ok || baseStatus == http.StatusNotFound || baseStatus == http.StatusMethodNotAllowed || baseStatus == http.StatusUnsupportedMediaType {
			continue
		}
		if strings.Contains(strings.ToLower(baseCT), "html") && looksLikeAuthGate(baseBody) {
			continue
		}
		sqliPayloads := []map[string]any{
			{pair[0]: "admin'--", pair[1]: "x"},
			{pair[0]: "' OR 1=1--", pair[1]: "x"},
			{pair[0]: "' OR '1'='1", pair[1]: "x"},
		}
		nosqlPayloads := []map[string]any{
			{pair[0]: map[string]any{"$ne": nil}, pair[1]: map[string]any{"$ne": nil}},
			{pair[0]: map[string]any{"$gt": ""}, pair[1]: map[string]any{"$gt": ""}},
		}
		for _, payload := range sqliPayloads {
			if sqliFound {
				break
			}
			body, status, ct, hdr, ok := w.postJSON(ctx, u.String(), payload)
			if ok && authResponseSucceeded(baseBody, baseStatus, body, status, ct, hdr) {
				raw, _ := json.Marshal(payload)
				recordWebFinding(sink, self, "high sql-injection "+pair[0], "sql_injection",
					"JSON login payload "+string(raw)+" returned a successful auth response (HTTP "+strconv.Itoa(status)+")",
					"curl -sSk -X POST -H 'Content-Type: application/json' -d '"+string(raw)+"' '"+u.String()+"'", 0.85)
				sqliFound = true
			}
		}
		for _, payload := range nosqlPayloads {
			if nosqlFound {
				break
			}
			body, status, ct, hdr, ok := w.postJSON(ctx, u.String(), payload)
			if ok && authResponseSucceeded(baseBody, baseStatus, body, status, ct, hdr) {
				raw, _ := json.Marshal(payload)
				recordWebFinding(sink, self, "high nosql-injection "+pair[0], "nosql_injection",
					"JSON operator payload "+string(raw)+" returned a successful auth response (HTTP "+strconv.Itoa(status)+")",
					"curl -sSk -X POST -H 'Content-Type: application/json' -d '"+string(raw)+"' '"+u.String()+"'", 0.85)
				nosqlFound = true
			}
		}
	}
}

func (w *WebVuln) postJSON(ctx context.Context, rawURL string, payload any) ([]byte, int, string, http.Header, bool) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, "", nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, "", nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0, "", nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), resp.Header, true
}

func authResponseSucceeded(baseBody []byte, baseStatus int, body []byte, status int, contentType string, hdr http.Header) bool {
	if hasJSONAuthToken(body) {
		return true
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, `"success":true`) || strings.Contains(lower, `"authenticated":true`) {
		return true
	}
	if status >= 300 && status < 400 {
		loc := strings.ToLower(hdr.Get("Location"))
		if loc != "" && !strings.Contains(loc, "login") && !strings.Contains(loc, "signin") && !strings.Contains(loc, "error") {
			return true
		}
	}
	if baseStatus >= 400 && status >= 200 && status < 300 && !bytes.Equal(bytes.TrimSpace(baseBody), bytes.TrimSpace(body)) &&
		!failureWordsRe.MatchString(lower) && (strings.Contains(contentType, "json") || strings.HasPrefix(strings.TrimSpace(lower), "{")) {
		return true
	}
	return false
}

func hasJSONAuthToken(body []byte) bool {
	if len(body) == 0 || !json.Valid(body) {
		return false
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	var walk func(any, int) bool
	walk = func(cur any, depth int) bool {
		if depth > 5 {
			return false
		}
		switch val := cur.(type) {
		case map[string]any:
			for k, child := range val {
				if authTokenKeys[strings.ToLower(k)] {
					if s, ok := child.(string); ok && len(strings.TrimSpace(s)) >= 8 {
						return true
					}
				}
			}
			for _, child := range val {
				if walk(child, depth+1) {
					return true
				}
			}
		case []any:
			for _, child := range val {
				if walk(child, depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(v, 0)
}

func authConfigured(ctx context.Context) bool {
	env := sources.EnvFromContext(ctx)
	return env.Auth != nil && len(env.Auth.Headers) > 0
}

func auth2Configured(ctx context.Context) bool {
	env := sources.EnvFromContext(ctx)
	return env.Auth2 != nil && len(env.Auth2.Headers) > 0
}

// getWithAuth2 sends a request as the second user so object-level
// authorization can be compared across two sessions.
func (w *WebVuln) getWithAuth2(ctx context.Context, rawURL string) ([]byte, int, string, bool) {
	env := sources.EnvFromContext(ctx)
	env.Auth = env.Auth2
	ctx2 := sources.WithEnv(ctx, env)
	return w.get(ctx2, rawURL)
}

// checkCrossUserIDOR confirms an IDOR when a second user's session receives the
// same object content from a URL originally loaded by the first user.
func (w *WebVuln) checkCrossUserIDOR(ctx context.Context, u *url.URL, baseBody []byte, baseStatus int, sink sources.Sink, self graph.Ref) bool {
	if !auth2Configured(ctx) || baseStatus < 200 || baseStatus >= 300 {
		return false
	}
	if !sensitivePageRe.MatchString(u.Path) && !idorPathRe.MatchString(u.Path) {
		hasIDParam := false
		for name := range u.Query() {
			if idorParamRe.MatchString(name) {
				hasIDParam = true
				break
			}
		}
		if !hasIDParam {
			return false
		}
	}
	if !w.extraOnce("cross-idor:" + u.String()) {
		return false
	}
	body, status, _, ok := w.getWithAuth2(ctx, u.String())
	if !ok || status < 200 || status >= 300 || len(bytes.TrimSpace(body)) < 20 || looksLikeAuthGate(body) {
		return false
	}
	if !similarBodies(baseBody, body) {
		return false
	}
	recordWebFinding(sink, self, "high idor-cross-user "+u.Path, "idor",
		"a second user's session received the same object content from "+u.String(),
		"curl -sSk '<second-user-session>' '"+u.String()+"'", 0.9)
	return true
}

// getWithoutAuth sends a request with no run environment on its context, so the
// auth transport adds no session cookie or Authorization header.
func (w *WebVuln) getWithoutAuth(rawURL string) ([]byte, int, string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, "", false
	}
	req.Header.Set("User-Agent", "fal-x")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0, "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), true
}

// checkAuthBypass re-requests a protected-looking page without credentials. It
// reports only when the unauthenticated response still serves a similar page
// rather than a login form or redirect.
func (w *WebVuln) checkAuthBypass(ctx context.Context, u *url.URL, baseBody []byte, baseStatus int, sink sources.Sink, self graph.Ref) bool {
	if !authConfigured(ctx) || baseStatus < 200 || baseStatus >= 300 || !sensitivePageRe.MatchString(u.Path) || authPagePathRe.MatchString(u.Path) {
		return false
	}
	if looksLikeAuthGate(baseBody) {
		return false
	}
	body, status, _, ok := w.getWithoutAuth(u.String())
	if !ok || status < 200 || status >= 300 || len(bytes.TrimSpace(body)) < 40 || looksLikeAuthGate(body) {
		return false
	}
	if !similarBodies(baseBody, body) {
		return false
	}
	recordWebFinding(sink, self, "medium authentication-bypass "+u.Path, "authentication_bypass",
		"GET "+u.String()+" without credentials returned HTTP "+strconv.Itoa(status)+" with content matching the authenticated page",
		"curl -sSk '"+u.String()+"'", 0.8)
	return true
}

// checkIDOR mutates the last numeric path segment of a sensitive object path
// (for example /users/v1/1 -> /users/v1/2) and reports when another object is
// served with different content.
func (w *WebVuln) checkIDOR(ctx context.Context, u *url.URL, baseBody []byte, baseStatus int, sink sources.Sink, self graph.Ref) bool {
	if baseStatus < 200 || baseStatus >= 300 || len(bytes.TrimSpace(baseBody)) < 20 || !idorPathRe.MatchString(u.Path) {
		return false
	}
	if w.checkCrossUserIDOR(ctx, u, baseBody, baseStatus, sink, self) {
		return true
	}
	if !authConfigured(ctx) {
		return false
	}
	matches := numericPathRe.FindAllStringSubmatchIndex(u.Path, -1)
	if len(matches) == 0 {
		return false
	}
	last := matches[len(matches)-1]
	seg := u.Path[last[2]:last[3]]
	n, err := strconv.Atoi(seg)
	if err != nil {
		return false
	}
	alt := strconv.Itoa(n + 1)
	if n <= 0 {
		alt = "2"
	}
	next := *u
	next.Path = u.Path[:last[2]] + alt + u.Path[last[3]:]
	body, status, _, ok := w.get(ctx, next.String())
	if !ok || status < 200 || status >= 300 || len(bytes.TrimSpace(body)) < 20 || looksLikeAuthGate(body) {
		return false
	}
	if bytes.Equal(bytes.TrimSpace(baseBody), bytes.TrimSpace(body)) {
		return false
	}
	if len(body) > len(baseBody)*4 || len(baseBody) > len(body)*4 {
		return false
	}
	recordWebFinding(sink, self, "medium idor "+seg+"->"+alt, "idor",
		"GET "+next.String()+" returned a different object body (HTTP "+strconv.Itoa(status)+") than "+u.Path,
		"curl -sSk '"+next.String()+"'", 0.75)
	return true
}

// checkIDORQuery mutates a numeric object identifier in a query parameter (for
// example ?id=1 -> ?id=2) under a configured session and reports when another
// object's body is served.
func (w *WebVuln) checkIDORQuery(ctx context.Context, u *url.URL, name string, baseBody []byte, baseStatus int, sink sources.Sink, self graph.Ref) bool {
	if baseStatus < 200 || baseStatus >= 300 || len(bytes.TrimSpace(baseBody)) < 20 || !idorParamRe.MatchString(name) {
		return false
	}
	if w.checkCrossUserIDOR(ctx, u, baseBody, baseStatus, sink, self) {
		return true
	}
	if !authConfigured(ctx) {
		return false
	}
	cur := strings.TrimSpace(u.Query().Get(name))
	n, err := strconv.Atoi(cur)
	if err != nil {
		return false
	}
	alt := strconv.Itoa(n + 1)
	if n <= 0 {
		alt = "2"
	}
	next := withParam(u, name, alt)
	body, status, _, ok := w.get(ctx, next)
	if !ok || status < 200 || status >= 300 || len(bytes.TrimSpace(body)) < 20 || looksLikeAuthGate(body) {
		return false
	}
	if bytes.Equal(bytes.TrimSpace(baseBody), bytes.TrimSpace(body)) {
		return false
	}
	if len(body) > len(baseBody)*4 || len(baseBody) > len(body)*4 {
		return false
	}
	recordWebFinding(sink, self, "medium idor "+name+":"+cur+"->"+alt, "idor",
		"GET "+next+" returned a different object body (HTTP "+strconv.Itoa(status)+") than "+u.String(),
		"curl -sSk '"+next+"'", 0.75)
	return true
}

// looksLikeAuthGate is narrower than looksLikeLoginPage: it only treats a page
// as a login gate when it has a password form or a login-style title, so a
// protected page merely titled "Admin" is still tested for auth bypass.
func looksLikeAuthGate(body []byte) bool {
	if hasPasswordForm(body) {
		return true
	}
	title := pageTitle(body)
	if title == "" {
		return false
	}
	for _, word := range []string{"login", "log in", "sign in", "signin", "unauthorized", "forbidden", "access denied"} {
		if strings.Contains(title, word) {
			return true
		}
	}
	return false
}

func similarBodies(a, b []byte) bool {
	ta, tb := bytes.TrimSpace(a), bytes.TrimSpace(b)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	if bytes.Equal(ta, tb) {
		return true
	}
	if titleA, titleB := pageTitle(ta), pageTitle(tb); titleA != "" && titleA == titleB {
		return true
	}
	diff := len(ta) - len(tb)
	if diff < 0 {
		diff = -diff
	}
	limit := len(ta) / 4
	if limit < 120 {
		limit = 120
	}
	return diff <= limit
}

func pageTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(m[1])))
}
