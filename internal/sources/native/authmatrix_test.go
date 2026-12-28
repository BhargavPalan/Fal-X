package native

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestAuthMatrixDetectsNonAdminAccess(t *testing.T) {
	const adminPage = `<html><body><h1>Admin users</h1><p>Manage users, roles and permissions.</p></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/users" {
			http.NotFound(w, r)
			return
		}
		cookie, _ := r.Cookie("sid")
		if cookie == nil || (cookie.Value != "admin" && cookie.Value != "user") {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(adminPage))
	}))
	defer srv.Close()
	ctx := sources.WithEnv(context.Background(), sources.Env{Personas: []sources.Persona{
		{Name: "admin", Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=admin"}}},
		{Name: "user", Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=user"}}},
	}})
	s := &recSink{}
	a := NewAuthMatrix()
	if err := a.Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/admin/users"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high broken-function-level-authorization /admin/users") {
		t.Errorf("expected BFLA finding, facts=%+v", s.facts)
	}
}

func TestAuthMatrixSkipsWithoutAdminPersona(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	ctx := sources.WithEnv(context.Background(), sources.Env{Personas: []sources.Persona{
		{Name: "user", Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=user"}}},
	}})
	s := &recSink{}
	if err := NewAuthMatrix().Collect(ctx, graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/admin"}, s); err != nil {
		t.Fatal(err)
	}
	if len(s.facts) != 0 {
		t.Errorf("no admin persona should produce no findings, got %+v", s.facts)
	}
}
