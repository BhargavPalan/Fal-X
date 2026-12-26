// Package lab is a small, intentionally vulnerable HTTP application used to
// benchmark Fal-X's active web checks against known planted bugs. It contains no
// real vulnerability: each handler deliberately simulates one bug class so recall
// and precision can be measured per class offline, with no third-party target.
package lab

import (
	"html"
	"net/http"
	"strings"
)

// Bug is one vulnerability planted in the lab, identified by the class the
// scanner should report and the path where it lives.
type Bug struct {
	Class string
	Path  string
}

// Classes reported by the benchmark.
const (
	ClassXSS              = "xss"
	ClassSQLI             = "sqli"
	ClassOpenRedirect     = "open_redirect"
	ClassTraversal        = "path_traversal"
	ClassCSRF             = "csrf"
	ClassDebug            = "debug"
	ClassAdmin            = "admin"
	ClassDirectoryListing = "directory_listing"
)

// Planted returns the manifest of bugs deliberately present in Handler.
func Planted() []Bug {
	return []Bug{
		{ClassXSS, "/xss"},
		{ClassSQLI, "/sqli"},
		{ClassOpenRedirect, "/redirect"},
		{ClassTraversal, "/download"},
		{ClassCSRF, "/profile"},
		{ClassDebug, "/debug/pprof/"},
		{ClassAdmin, "/admin"},
		{ClassDirectoryListing, "/uploads/"},
	}
}

// URLs returns every URL the benchmark probes: the planted parameterised pages
// and their safe counterparts, so false positives on the safe versions count
// against precision.
func URLs(base string) []string {
	return []string{
		base + "/xss?q=hello",
		base + "/sqli?id=1",
		base + "/redirect?next=/home",
		base + "/download?file=readme.txt",
		base + "/profile",
		base + "/safe?q=hello",
		base + "/safe-sqli?id=1",
		base + "/safe-redirect?next=/home",
		base + "/safe-download?file=readme.txt",
		base + "/safe-form",
	}
}

// Handler serves the intentionally vulnerable lab application.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><a href="/profile">Profile</a></body></html>`))
	})

	// Reflected XSS: the query parameter is written into the page unescaped.
	mux.HandleFunc("/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><div>Results for ` + r.URL.Query().Get("q") + `</div></body></html>`))
	})

	// Error-based SQL injection: a quote produces a database error page.
	mux.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<html><body>You have an error in your SQL syntax; check the manual</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body>User 1</body></html>`))
	})

	// Open redirect: any absolute next URL is reflected into Location.
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.HasPrefix(next, "http://") || strings.HasPrefix(next, "https://") || strings.HasPrefix(next, "//") {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})

	// Path traversal: a file parameter containing .. reads /etc/passwd.
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if strings.Contains(file, "..") || strings.Contains(file, "etc/passwd") || strings.Contains(file, "win.ini") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
			return
		}
		_, _ = w.Write([]byte("readme contents"))
	})

	// Missing CSRF token: a state-changing POST form with no anti-CSRF field.
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/profile/update">` +
			`<input name="bio"><button type="submit">Save</button></form></body></html>`))
	})

	// Safe reflected output: the parameter is HTML-escaped.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><div>Results for ` + html.EscapeString(r.URL.Query().Get("q")) + `</div></body></html>`))
	})

	// Safe query: a quote is handled normally and no error is shown.
	mux.HandleFunc("/safe-sqli", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User 1"))
	})

	// Safe redirect: only a relative local path is accepted.
	mux.HandleFunc("/safe-redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
			next = "/"
		}
		http.Redirect(w, r, next, http.StatusFound)
	})

	// Safe download: only a known filename is served.
	mux.HandleFunc("/safe-download", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("file") == "readme.txt" {
			_, _ = w.Write([]byte("readme contents"))
			return
		}
		http.NotFound(w, r)
	})

	// Safe form: carries a hidden anti-CSRF token.
	mux.HandleFunc("/safe-form", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/safe-update">` +
			`<input type="hidden" name="csrf_token" value="t"><input name="bio"></form></body></html>`))
	})

	// Exposed debug endpoint: pprof index.
	mux.HandleFunc("/debug/pprof/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>/debug/pprof/<br>Types of profiles available:</body></html>`))
	})

	// Exposed admin interface: a plain admin login page.
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/admin/login">` +
			`<input name="user"><input type="password" name="pass"></form></body></html>`))
	})

	// Browsable uploads directory.
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/uploads/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Index of /uploads/</title></head>` +
			`<body><h1>Index of /uploads/</h1><a href="../">Parent Directory</a></body></html>`))
	})

	return mux
}

// CleanHandler serves a safe application with none of the planted bugs, used to
// measure false positives for the host-level admin/debug checks.
func CleanHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>clean</body></html>`))
	})
	return mux
}
