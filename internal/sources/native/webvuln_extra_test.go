package native

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func (s *recSink) hasEvidence(finding string) bool {
	for _, f := range s.facts {
		if f.key == "evidence" && strings.HasPrefix(f.value, finding+" | ") {
			return true
		}
	}
	return false
}

func (s *recSink) hasRepro(finding string) bool {
	for _, f := range s.facts {
		if f.key == "reproduction" && strings.HasPrefix(f.value, finding+" | curl ") {
			return true
		}
	}
	return false
}

func TestWebVulnSSTIAndCRLF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/render":
			q := r.URL.Query().Get("template")
			if strings.Contains(q, "{{1337*7}}") {
				_, _ = w.Write([]byte("<html><body>rendered 9359</body></html>"))
				return
			}
			_, _ = w.Write([]byte("<html><body>render page</body></html>"))
		case "/go":
			v := r.URL.Query().Get("next")
			if parts := strings.SplitN(v, "\r\n", 2); len(parts) == 2 {
				if k, val, ok := strings.Cut(parts[1], ": "); ok {
					w.Header().Set(k, val)
				}
			}
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/render?template=hello"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high ssti template") {
		t.Errorf("expected SSTI finding, facts=%+v", s.facts)
	}
	if !s.hasFact("exposure", "ssti") {
		t.Errorf("expected ssti exposure, facts=%+v", s.facts)
	}
	if !s.hasEvidence("high ssti template") || !s.hasRepro("high ssti template") {
		t.Errorf("expected evidence and curl reproduction, facts=%+v", s.facts)
	}

	s = &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/go?next=home"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium crlf-injection next") {
		t.Errorf("expected CRLF finding, facts=%+v", s.facts)
	}
}

func TestWebVulnBlindCommandCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if idx := strings.Index(host, "curl -s "); idx >= 0 {
			cb := strings.TrimSpace(host[idx+len("curl -s "):])
			if resp, err := testGet(r.Context(), cb); err == nil { //nolint:gosec // test fixture simulates command execution callback
				_ = resp.Body.Close()
			}
		}
		_, _ = w.Write([]byte("pong"))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/ping?host=127.0.0.1"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high os-command-injection-blind host") {
		t.Errorf("expected blind command injection finding, facts=%+v", s.facts)
	}
}

func TestWebVulnXXE(t *testing.T) {
	sysRe := regexp.MustCompile(`SYSTEM "([^"]+)"`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xml" && r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			if m := sysRe.FindSubmatch(body); len(m) == 2 {
				if resp, err := testGet(r.Context(), string(m[1])); err == nil { //nolint:gosec // test fixture resolves the XML external entity
					_ = resp.Body.Close()
				}
			}
			_, _ = w.Write([]byte("<ok/>"))
			return
		}
		_, _ = w.Write([]byte("xml service"))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/xml"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high xxe") {
		t.Errorf("expected XXE finding, facts=%+v", s.facts)
	}
}

func TestWebVulnBooleanBlindSQLi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		body := "<html><head><title>Item</title></head><body>item 1 details shown here</body></html>"
		if strings.Contains(id, "1=2") || strings.Contains(id, "'1'='2") || strings.Contains(id, "1=2--") {
			body = "<html><head><title>Item</title></head><body>no matching records found</body></html>"
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/item?id=1"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high sql-injection-boolean id") {
		t.Errorf("expected boolean SQLi finding, facts=%+v", s.facts)
	}
}

func TestWebVulnDefaultCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
				<input name="username"><input name="password" type="password">
				<input type="submit" value="Login"></form></body></html>`))
			return
		}
		if r.URL.Path == "/login" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.FormValue("username") == "admin" && r.FormValue("password") == "password" {
				http.Redirect(w, r, "/dashboard", http.StatusFound)
				return
			}
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/login"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high default-credentials admin/password") {
		t.Errorf("expected default credentials finding, facts=%+v", s.facts)
	}
}

func TestWebVulnFormLoginSQLi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
				<input name="username"><input name="password" type="password">
				<input type="submit" value="Login"></form></body></html>`))
			return
		}
		if r.URL.Path == "/login" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			if strings.Contains(r.FormValue("username"), "'--") {
				http.Redirect(w, r, "/dashboard", http.StatusFound)
				return
			}
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/login"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high sql-injection username") {
		t.Errorf("expected form login SQLi finding, facts=%+v", s.facts)
	}
}

func TestWebVulnStoredXSS(t *testing.T) {
	var mu sync.Mutex
	var stored []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/guestbook" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			mu.Lock()
			stored = append(stored, r.FormValue("message"))
			mu.Unlock()
			_, _ = w.Write([]byte("<html><body>thanks for signing</body></html>"))
			return
		}
		mu.Lock()
		entries := strings.Join(stored, "")
		mu.Unlock()
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/guestbook">
			<input name="message"><input type="submit" value="Sign"></form><div>` + entries + `</div></body></html>`))
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/guestbook"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high stored-xss") {
		t.Errorf("expected stored XSS finding, facts=%+v", s.facts)
	}
}

func TestWebVulnHostHeaderInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>reset link host: " + r.Host + " fwd: " + r.Header.Get("X-Forwarded-Host") + "</body></html>")) //nolint:gosec // intentionally reflected host-header fixture
	}))
	defer srv.Close()
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium host-header-injection X-Forwarded-Host") &&
		!s.hasFact("finding", "medium host-header-injection Host") {
		t.Errorf("expected host header injection finding, facts=%+v", s.facts)
	}
}

func TestWebVulnUploadExecution(t *testing.T) {
	var mu sync.Mutex
	saved := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/upload" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/upload" enctype="multipart/form-data">
				<input type="file" name="file"><input type="submit" value="Upload"></form></body></html>`))
		case r.URL.Path == "/upload" && r.Method == http.MethodPost:
			f, hdr, err := r.FormFile("file")
			if err != nil {
				http.Error(w, "missing", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(f)
			mu.Lock()
			saved[hdr.Filename] = string(b)
			mu.Unlock()
			_, _ = w.Write([]byte("uploaded"))
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			name := strings.TrimPrefix(r.URL.Path, "/upload/")
			mu.Lock()
			content, ok := saved[name]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			if strings.HasSuffix(name, ".php") {
				// Simulate an executed PHP file: return the echoed marker only.
				marker := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(content, `<?php echo "`), `"; ?>`), `"`)
				_, _ = w.Write([]byte(marker))
				return
			}
			_, _ = w.Write([]byte(content))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/upload"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "critical unrestricted-file-upload-exec file") {
		t.Errorf("expected upload execution finding, facts=%+v", s.facts)
	}
}

func TestWebVulnExtraClasses(t *testing.T) {
	var rfiHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ldap":
			if strings.Contains(r.URL.Query().Get("q"), "*)(uid=*") {
				http.Error(w, "javax.naming.NamingException: invalid DN syntax", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("ok"))
		case "/serialized":
			_, _ = w.Write([]byte("data=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="))
		case "/api/profile":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":1,"name":"Alice","password_hash":"abc","email":"a@example.test"}`))
		case "/view":
			if page := r.URL.Query().Get("page"); strings.HasPrefix(page, "http") {
				if resp, err := testGet(r.Context(), page); err == nil { //nolint:gosec // test fixture simulates remote file inclusion
					_, _ = io.Copy(w, resp.Body)
					_ = resp.Body.Close()
					return
				}
			}
			_, _ = w.Write([]byte("page content"))
		case "/cache":
			w.Header().Set("Cache-Control", "public, max-age=60")
			_, _ = w.Write([]byte("<html><body>host: " + r.Header.Get("X-Forwarded-Host") + "</body></html>")) //nolint:gosec // intentionally reflected host-header fixture
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	wv := NewWebVuln()
	check := func(path, wantFinding, wantExposure string) {
		t.Helper()
		s := &recSink{}
		if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + path}, s); err != nil {
			t.Fatal(err)
		}
		if !s.hasFact("finding", wantFinding) || !s.hasFact("exposure", wantExposure) {
			t.Errorf("%s: expected %q/%q, facts=%+v", path, wantFinding, wantExposure, s.facts)
		}
	}
	check("/ldap?q=x", "high ldap-injection q", "ldap_injection")
	check("/serialized", "medium insecure-deserialization java-serialized", "deserialization_like")
	check("/api/profile", "medium sensitive-data-exposure password_hash", "sensitive_data_exposure")
	check("/cache", "medium web-cache-poisoning X-Forwarded-Host", "cache_poisoning")
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/view?page=x"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high rfi page") {
		t.Errorf("expected RFI finding, facts=%+v", s.facts)
	}
	if !s.hasEvidence("high rfi page") {
		t.Errorf("expected RFI evidence, facts=%+v", s.facts)
	}
	_ = rfiHits
}

func TestWebVulnUpload(t *testing.T) {
	var mu sync.Mutex
	saved := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/upload" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/upload" enctype="multipart/form-data">
				<input type="file" name="file"><input type="submit" value="Upload"></form></body></html>`))
		case r.URL.Path == "/upload" && r.Method == http.MethodPost:
			f, hdr, err := r.FormFile("file")
			if err != nil {
				http.Error(w, "missing", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(f)
			mu.Lock()
			saved[hdr.Filename] = string(b)
			mu.Unlock()
			_, _ = w.Write([]byte("uploaded"))
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			name := strings.TrimPrefix(r.URL.Path, "/upload/")
			mu.Lock()
			content, ok := saved[name]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(content))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	wv := NewWebVuln()
	s := &recSink{}
	if err := wv.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/upload"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high unrestricted-file-upload file") {
		t.Errorf("expected upload finding, facts=%+v", s.facts)
	}
}
