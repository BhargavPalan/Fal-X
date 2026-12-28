package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// authFlags holds the authentication options shared by scan and monitor.
type authFlags struct {
	headers   multiFlag
	cookie    string
	loginURL  string
	user      string
	pass      string
	userField string
	passField string

	loginURL2 string
	user2     string
	pass2     string

	personas multiFlag
}

func addAuthFlags(fs *flag.FlagSet, o *authFlags) {
	fs.Var(&o.headers, "header", "extra HTTP header for target requests, Name: Value (repeatable)")
	fs.StringVar(&o.cookie, "cookie", "", "Cookie header value for target requests")
	fs.StringVar(&o.loginURL, "login-url", "", "login page URL for form login before scanning")
	fs.StringVar(&o.user, "login-user", "", "username for --login-url (default $FALX_LOGIN_USER)")
	fs.StringVar(&o.pass, "login-pass", "", "password for --login-url (default $FALX_LOGIN_PASS)")
	fs.StringVar(&o.userField, "login-user-field", "username", "form field name for the username")
	fs.StringVar(&o.passField, "login-pass-field", "password", "form field name for the password")
	fs.StringVar(&o.loginURL2, "login-url-2", "", "optional second user's login URL for differential IDOR checks")
	fs.StringVar(&o.user2, "login-user-2", "", "username for --login-url-2 (default $FALX_LOGIN_USER2)")
	fs.StringVar(&o.pass2, "login-pass-2", "", "password for --login-url-2 (default $FALX_LOGIN_PASS2)")
	fs.Var(&o.personas, "persona", "named session for authorization-matrix checks: name=loginURL,username,password (repeatable; names admin/user are compared)")
}

// buildPersonas logs in the named sessions used by authorization-matrix checks.
// Each value is name=loginURL,username,password. Names are used as roles, so an
// "admin" persona is compared against non-admin personas.
func (o *authFlags) buildPersonas(ctx context.Context, env sources.Env) ([]sources.Persona, error) {
	var out []sources.Persona
	for _, raw := range o.personas {
		name, rest, ok := strings.Cut(raw, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if !ok || name == "" {
			return nil, logging.Usagef("invalid --persona %q: expected name=loginURL,username,password", raw)
		}
		parts := strings.SplitN(rest, ",", 3)
		if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" || parts[2] == "" {
			return nil, logging.Usagef("invalid --persona %q: expected name=loginURL,username,password", raw)
		}
		loginURL := strings.TrimSpace(parts[0])
		user := strings.TrimSpace(parts[1])
		pass := parts[2]
		base := &sources.Auth{Headers: map[string]string{}}
		cookies, token, err := loginForm(ctx, loginURL, user, pass, o.userField, o.passField, base)
		if err != nil {
			return nil, logging.Runtimef("persona %s login: %v", name, err)
		}
		headers := map[string]string{}
		if cookies != "" {
			headers["Cookie"] = cookies
		}
		if token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		out = append(out, sources.Persona{Name: name, Auth: &sources.Auth{Headers: headers}})
	}
	return out, nil
}
func (o *authFlags) buildSecondary(ctx context.Context, env sources.Env) (*sources.Auth, error) {
	if strings.TrimSpace(o.loginURL2) == "" {
		return nil, nil
	}
	user := strings.TrimSpace(o.user2)
	if user == "" {
		user = strings.TrimSpace(env.Vars["FALX_LOGIN_USER2"])
	}
	if user == "" {
		user = strings.TrimSpace(os.Getenv("FALX_LOGIN_USER2"))
	}
	pass := o.pass2
	if pass == "" {
		pass = env.Vars["FALX_LOGIN_PASS2"]
	}
	if pass == "" {
		pass = os.Getenv("FALX_LOGIN_PASS2")
	}
	if user == "" || pass == "" {
		return nil, logging.Usagef("--login-url-2 needs a username and password (flags or FALX_LOGIN_USER2/FALX_LOGIN_PASS2)")
	}
	base := &sources.Auth{Headers: map[string]string{}}
	cookies, token, err := loginForm(ctx, o.loginURL2, user, pass, o.userField, o.passField, base)
	if err != nil {
		return nil, logging.Runtimef("second login: %v", err)
	}
	headers := map[string]string{}
	if cookies != "" {
		headers["Cookie"] = cookies
	}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	return &sources.Auth{Headers: headers}, nil
}

// build creates the Auth value, optionally logging in first. It never logs a
// password, cookie or session token.
func (o *authFlags) build(ctx context.Context, env sources.Env) (*sources.Auth, error) {
	headers := map[string]string{}
	for _, raw := range o.headers {
		k, v, ok := strings.Cut(raw, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, logging.Usagef("invalid --header %q: expected Name: Value", raw)
		}
		headers[k] = v
	}
	if strings.TrimSpace(o.cookie) != "" {
		headers["Cookie"] = strings.TrimSpace(o.cookie)
	}
	auth := &sources.Auth{Headers: headers}
	if strings.TrimSpace(o.loginURL) == "" {
		return auth, nil
	}
	user := strings.TrimSpace(o.user)
	if user == "" {
		user = strings.TrimSpace(env.Vars["FALX_LOGIN_USER"])
	}
	if user == "" {
		user = strings.TrimSpace(os.Getenv("FALX_LOGIN_USER"))
	}
	pass := o.pass
	if pass == "" {
		pass = env.Vars["FALX_LOGIN_PASS"]
	}
	if pass == "" {
		pass = os.Getenv("FALX_LOGIN_PASS")
	}
	if user == "" || pass == "" {
		return nil, logging.Usagef("--login-url needs a username and password (flags or FALX_LOGIN_USER/FALX_LOGIN_PASS)")
	}
	cookies, token, err := loginForm(ctx, o.loginURL, user, pass, o.userField, o.passField, auth)
	if err != nil {
		return nil, logging.Runtimef("%v", err)
	}
	if cookies != "" {
		if existing := auth.Headers["Cookie"]; existing != "" {
			auth.Headers["Cookie"] = existing + "; " + cookies
		} else {
			auth.Headers["Cookie"] = cookies
		}
	}
	if token != "" && auth.Headers["Authorization"] == "" {
		auth.Headers["Authorization"] = "Bearer " + token
	}
	// Remember how to log in again so a session that expires mid-scan can be
	// renewed automatically instead of blinding the rest of the run.
	baseHeaders := map[string]string{}
	for k, v := range headers {
		baseHeaders[k] = v
	}
	loginURL, user, pass := o.loginURL, user, pass
	userField, passField := o.userField, o.passField
	auth.SetRefresh(func() (map[string]string, error) {
		base := &sources.Auth{Headers: baseHeaders}
		cookies, token, err := loginForm(context.Background(), loginURL, user, pass, userField, passField, base)
		if err != nil {
			return nil, err
		}
		next := map[string]string{}
		for k, v := range baseHeaders {
			next[k] = v
		}
		if cookies != "" {
			if existing := next["Cookie"]; existing != "" {
				next["Cookie"] = existing + "; " + cookies
			} else {
				next["Cookie"] = cookies
			}
		}
		if token != "" && next["Authorization"] == "" {
			next["Authorization"] = "Bearer " + token
		}
		return next, nil
	})
	return auth, nil
}

var (
	formTagRe = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	inputRe   = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	buttonRe  = regexp.MustCompile(`(?is)<button\b[^>]*>`)
	hiddenRe  = regexp.MustCompile(`(?i)type\s*=\s*["']?hidden["']?`)
)

// loginForm authenticates against a standard HTML form or a JSON login endpoint.
// It first tries the page as an HTML form; when the URL has no form (for example
// an API login endpoint that answers GET with 405 or JSON), it posts JSON and
// captures session cookies and any token in the JSON response.
func loginForm(ctx context.Context, loginURL, user, pass, userField, passField string, base *sources.Auth) (string, string, error) {
	u, err := url.Parse(loginURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("login: invalid --login-url")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", "", fmt.Errorf("login: cookie jar: %w", err)
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // login may be against a test host with a self-signed certificate
		},
	}
	applyHeaders := func(req *http.Request) {
		req.Header.Set("User-Agent", "fal-x")
		if base != nil {
			for k, v := range base.Headers {
				if !strings.EqualFold(k, "Cookie") {
					req.Header.Set(k, v)
				}
			}
		}
	}
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, loginURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("login: build request: %w", err)
	}
	applyHeaders(getReq)
	resp, err := client.Do(getReq)
	if err != nil {
		return "", "", fmt.Errorf("login: fetch %s failed: %w", u.Host, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	pageURL := u
	if resp.Request != nil && resp.Request.URL != nil {
		pageURL = resp.Request.URL
	}
	if resp.StatusCode >= 400 || !formTagRe.Match(body) {
		cookies, token, jerr := loginJSON(ctx, client, applyHeaders, u, user, pass, userField, passField)
		if jerr == nil {
			return cookies, token, nil
		}
		if resp.StatusCode >= 400 {
			return "", "", fmt.Errorf("login: form page returned HTTP %d", resp.StatusCode)
		}
		return "", "", jerr
	}
	postURL := pageURL
	if ft := formTagRe.FindString(string(body)); ft != "" {
		if action := attrValue(ft, "action"); action != "" {
			if ref, err := url.Parse(action); err == nil {
				postURL = pageURL.ResolveReference(ref)
			}
		}
	}
	form := url.Values{}
	form.Set(userField, user)
	form.Set(passField, pass)
	// Include hidden fields (CSRF tokens, form state) and the submit control. Many
	// frameworks only process the login when the submit button's name is present.
	for _, tag := range inputRe.FindAllString(string(body), -1) {
		name := attrValue(tag, "name")
		if name == "" {
			continue
		}
		if hiddenRe.MatchString(tag) {
			if _, exists := form[name]; !exists {
				form.Set(name, attrValue(tag, "value"))
			}
			continue
		}
		typ := strings.ToLower(attrValue(tag, "type"))
		if typ == "submit" || typ == "image" {
			if _, exists := form[name]; !exists {
				form.Set(name, attrValue(tag, "value"))
			}
		}
	}
	for _, tag := range buttonRe.FindAllString(string(body), -1) {
		if typ := strings.ToLower(attrValue(tag, "type")); typ != "" && typ != "submit" {
			continue
		}
		name := attrValue(tag, "name")
		if name == "" {
			continue
		}
		if _, exists := form[name]; !exists {
			form.Set(name, attrValue(tag, "value"))
		}
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", fmt.Errorf("login: build form request: %w", err)
	}
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	applyHeaders(post)
	presp, err := client.Do(post)
	if err != nil {
		return "", "", fmt.Errorf("login: submit to %s failed", u.Host)
	}
	respBody, _ := io.ReadAll(io.LimitReader(presp.Body, 1<<20))
	_ = presp.Body.Close()
	if presp.StatusCode >= 400 {
		return "", "", fmt.Errorf("login: server answered HTTP %d", presp.StatusCode)
	}
	targets := []*url.URL{pageURL}
	if postURL != nil {
		targets = append(targets, postURL)
	}
	if presp.Request != nil && presp.Request.URL != nil {
		targets = append(targets, presp.Request.URL)
	}
	return collectJarCookies(jar, targets), extractBearerToken(respBody), nil
}

// loginJSON posts JSON credentials to an API login endpoint. It retries common
// username field aliases when the configured/default field is rejected, so
// email-based APIs work without extra flags.
func loginJSON(ctx context.Context, client *http.Client, applyHeaders func(*http.Request), u *url.URL, user, pass, userField, passField string) (string, string, error) {
	pairs := [][2]string{{userField, passField}}
	if userField == "username" {
		pairs = append(pairs, [2]string{"email", passField}, [2]string{"userName", passField})
	}
	var lastErr error
	for _, pair := range pairs {
		payload, _ := json.Marshal(map[string]string{pair[0]: user, pair[1]: pass})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(string(payload)))
		if err != nil {
			return "", "", fmt.Errorf("login: build JSON request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		applyHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			return "", "", fmt.Errorf("login: JSON submit to %s failed", u.Host)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			lastErr = fmt.Errorf("login: server answered HTTP %d", resp.StatusCode)
			continue
		}
		targets := []*url.URL{u}
		if resp.Request != nil && resp.Request.URL != nil {
			targets = append(targets, resp.Request.URL)
		}
		return collectJarCookies(client.Jar, targets), extractBearerToken(body), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("login: JSON endpoint rejected credentials")
	}
	return "", "", lastErr
}

func collectJarCookies(jar http.CookieJar, targets []*url.URL) string {
	var parts []string
	seen := map[string]bool{}
	for _, t := range targets {
		// Query both the page's real path and the root: a framework scoping its
		// session cookie to a context path (for example /WebGoat) is only returned
		// for a request path under that prefix.
		for _, p := range []string{t.Path, "/"} {
			target := *t
			if p == "" {
				p = "/"
			}
			target.Path = p
			for _, c := range jar.Cookies(&target) {
				if !seen[c.Name] {
					seen[c.Name] = true
					parts = append(parts, c.Name+"="+c.Value)
				}
			}
		}
	}
	return strings.Join(parts, "; ")
}

var tokenJSONKeys = map[string]bool{
	"token": true, "access_token": true, "accesstoken": true, "access-token": true,
	"jwt": true, "auth_token": true, "authtoken": true, "id_token": true,
	"session_token": true, "sessiontoken": true,
}

// extractBearerToken finds a token string in a JSON login response, including
// nested envelopes such as {"authentication":{"token":"..."}}.
func extractBearerToken(body []byte) string {
	if len(body) == 0 || !json.Valid(body) {
		return ""
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	var walk func(any, int) string
	walk = func(cur any, depth int) string {
		if depth > 5 {
			return ""
		}
		switch val := cur.(type) {
		case map[string]any:
			for k, child := range val {
				if tokenJSONKeys[strings.ToLower(k)] {
					if s, ok := child.(string); ok && len(strings.TrimSpace(s)) >= 8 {
						return strings.TrimSpace(s)
					}
				}
			}
			for _, child := range val {
				if s := walk(child, depth+1); s != "" {
					return s
				}
			}
		case []any:
			for _, child := range val {
				if s := walk(child, depth+1); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return walk(v, 0)
}

// attrValue extracts an HTML attribute value from one tag, quoted or unquoted.
func attrValue(tag, name string) string {
	re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}
