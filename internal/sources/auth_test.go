package sources

import (
	"context"
	"net/http"
	"testing"
)

func TestIsLogoutURL(t *testing.T) {
	for _, raw := range []string{
		"http://example.test/logout",
		"https://example.test/users/logout.php",
		"http://example.test/sign-out?next=/",
		"http://example.test/account/signout",
	} {
		if !IsLogoutURL(raw) {
			t.Errorf("IsLogoutURL(%q) = false", raw)
		}
	}
	for _, raw := range []string{
		"http://example.test/",
		"http://example.test/logout-report",
		"http://example.test/account/session",
	} {
		if IsLogoutURL(raw) {
			t.Errorf("IsLogoutURL(%q) = true", raw)
		}
	}
}

func TestAuthApplySkipsLogoutPaths(t *testing.T) {
	a := &Auth{Headers: map[string]string{"Cookie": "sid=abc", "Authorization": "Bearer tok"}}
	for _, raw := range []string{
		"http://example.test/logout",
		"https://example.test/users/logout.php",
		"http://example.test/sign-out?next=/",
		"http://example.test/account/signout",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
		a.Apply(req)
		if req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
			t.Errorf("%s received session headers", raw)
		}
	}
	for _, raw := range []string{
		"http://example.test/",
		"http://example.test/logout-report",
		"http://example.test/account/session",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
		a.Apply(req)
		if req.Header.Get("Cookie") != "sid=abc" {
			t.Errorf("%s did not receive cookie", raw)
		}
	}
}
