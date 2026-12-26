package lab

import (
	"io"
	"net/http"
	"strings"
)

// StressHandler serves a broader intentionally vulnerable application for
// end-to-end stress testing: the original easy lab bugs plus API CORS
// misconfiguration, GraphQL introspection, OpenAPI spec exposure, source-map
// exposure, TRACE, unsafe session cookies, missing security headers, exposed
// configuration/SQL files, a client-rendered admin login, and an unlinked
// dashboard form discovered only by content discovery.
func StressHandler() http.Handler {
	base := Handler()
	mux := http.NewServeMux()

	// Mount the original lab behind this handler's specific routes.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if r.Method == http.MethodOptions {
				w.Header().Set("Allow", "GET, HEAD, OPTIONS, TRACE")
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.Method == http.MethodTrace {
				_, _ = w.Write([]byte("TRACE / HTTP/1.1\r\nHost: " + r.Host + "\r\n\r\n"))
				return
			}
			//nolint:gosec // fixture: deliberately missing Secure/HttpOnly for cookie-flag detection
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "stress-session", Path: "/"})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Stress Lab</title></head><body>
<a href="/xss?q=hello">x</a>
<a href="/sqli?id=1">s</a>
<a href="/redirect?next=/home">r</a>
<a href="/download?file=readme.txt">d</a>
<a href="/profile">p</a>
<a href="/api/data">api</a>
<a href="/uploads/">uploads</a>
<script src="/app.js"></script>
</body></html>`))
			return
		}
		base.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"email":"admin@example.test"}]}`))
	})

	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if !strings.Contains(string(body), "__schema") {
			http.Error(w, "query required", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}`))
	})

	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"Stress API","version":"1"},
			"paths":{"/api/data":{"get":{}},"/dashboard":{"get":{}}}}`))
	})

	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`const api = "/api/data"; //# sourceMappingURL=/app.js.map` + "\n"))
	})

	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"sources":["src/app.ts","src/secret.ts"],"mappings":""}`))
	})

	mux.HandleFunc("/.env", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("DB_PASSWORD=stress-secret\nAPI_KEY=stress-key\n"))
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
	})
	mux.HandleFunc("/backup.sql", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("CREATE TABLE users (id int, email text);\n"))
	})

	// Unlinked page with a tokenless state-changing form; discovered by dirbust.
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Dashboard</title></head><body>
<form method="post" action="/dashboard/save"><input name="setting"><button>Save</button></form>
</body></html>`))
	})

	// Client-rendered admin login page carrying an admin title but no static form.
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Stress Admin Panel</title></head><body><div id="root"></div></body></html>`))
	})

	return mux
}
