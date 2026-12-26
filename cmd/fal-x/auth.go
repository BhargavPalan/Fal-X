package main

import (
	"context"
	"crypto/tls"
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
}

func addAuthFlags(fs *flag.FlagSet, o *authFlags) {
	fs.Var(&o.headers, "header", "extra HTTP header for target requests, Name: Value (repeatable)")
	fs.StringVar(&o.cookie, "cookie", "", "Cookie header value for target requests")
	fs.StringVar(&o.loginURL, "login-url", "", "login page URL for form login before scanning")
	fs.StringVar(&o.user, "login-user", "", "username for --login-url (default $FALX_LOGIN_USER)")
	fs.StringVar(&o.pass, "login-pass", "", "password for --login-url (default $FALX_LOGIN_PASS)")
	fs.StringVar(&o.userField, "login-user-field", "username", "form field name for the username")
	fs.StringVar(&o.passField, "login-pass-field", "password", "form field name for the password")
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
	cookies, err := loginForm(ctx, o.loginURL, user, pass, o.userField, o.passField, auth)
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
	return auth, nil
}

var (
	formTagRe = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	inputRe   = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	hiddenRe  = regexp.MustCompile(`(?i)type\s*=\s*["']?hidden["']?`)
)

// loginForm performs a GET to fetch the login form (including hidden CSRF fields),
// then a form POST to the form's action with the username and password, returning
// the session cookies collected by the cookie jar. Only standard form login is
// supported.
func loginForm(ctx context.Context, loginURL, user, pass, userField, passField string, base *sources.Auth) (string, error) {
	u, err := url.Parse(loginURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("login: invalid --login-url")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", fmt.Errorf("login: cookie jar: %w", err)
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
		return "", fmt.Errorf("login: build request: %w", err)
	}
	applyHeaders(getReq)
	resp, err := client.Do(getReq)
	if err != nil {
		return "", fmt.Errorf("login: fetch %s failed: %v", u.Host, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("login: form page returned HTTP %d", resp.StatusCode)
	}
	pageURL := u
	if resp.Request != nil && resp.Request.URL != nil {
		pageURL = resp.Request.URL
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
	for _, tag := range inputRe.FindAllString(string(body), -1) {
		if !hiddenRe.MatchString(tag) {
			continue
		}
		name := attrValue(tag, "name")
		if name == "" {
			continue
		}
		val := attrValue(tag, "value")
		if _, exists := form[name]; !exists {
			form.Set(name, val)
		}
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("login: build form request: %w", err)
	}
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	applyHeaders(post)
	presp, err := client.Do(post)
	if err != nil {
		return "", fmt.Errorf("login: submit to %s failed", u.Host)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(presp.Body, 1<<20))
	_ = presp.Body.Close()
	if presp.StatusCode >= 400 {
		return "", fmt.Errorf("login: server answered HTTP %d", presp.StatusCode)
	}
	// Collect cookies for the login host and any redirected target host.
	targets := []*url.URL{pageURL}
	if postURL != nil {
		targets = append(targets, postURL)
	}
	if presp.Request != nil && presp.Request.URL != nil {
		targets = append(targets, presp.Request.URL)
	}
	var parts []string
	seen := map[string]bool{}
	for _, t := range targets {
		target := *t
		target.Path = "/"
		for _, c := range jar.Cookies(&target) {
			if !seen[c.Name] {
				seen[c.Name] = true
				parts = append(parts, c.Name+"="+c.Value)
			}
		}
	}
	return strings.Join(parts, "; "), nil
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
