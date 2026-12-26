package native

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestWebSpecGraphQLDeepChecks(t *testing.T) {
	deepSchema := map[string]any{
		"data": map[string]any{"__schema": map[string]any{
			"queryType": map[string]any{"fields": []any{
				map[string]any{"name": "users", "args": []any{}},
				map[string]any{"name": "ping", "args": []any{}},
			}},
			"mutationType": map[string]any{"fields": []any{
				map[string]any{"name": "deleteUser", "args": []any{}},
			}},
			"types": []any{
				map[string]any{"name": "Query", "fields": []any{
					map[string]any{"name": "users", "args": []any{}, "type": map[string]any{"kind": "OBJECT", "name": "User"}},
					map[string]any{"name": "ping", "args": []any{}, "type": map[string]any{"kind": "SCALAR", "name": "String"}},
				}},
				map[string]any{"name": "User", "fields": []any{
					map[string]any{"name": "profile", "args": []any{}, "type": map[string]any{"kind": "OBJECT", "name": "Profile"}},
				}},
				map[string]any{"name": "Profile", "fields": []any{
					map[string]any{"name": "account", "args": []any{}, "type": map[string]any{"kind": "OBJECT", "name": "Account"}},
				}},
				map[string]any{"name": "Account", "fields": []any{
					map[string]any{"name": "name", "args": []any{}, "type": map[string]any{"kind": "SCALAR", "name": "String"}},
				}},
			},
		}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("home"))
			return
		}
		if r.URL.Path != "/graphql" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, "__schema") && strings.Contains(req.Query, "types"):
			_ = json.NewEncoder(w).Encode(deepSchema)
		case strings.Contains(req.Query, "__schema"):
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case strings.Contains(req.Query, "users"):
			_, _ = w.Write([]byte(`{"data":{"users":{"profile":{"account":{"__typename":"Account"}}}}}`))
		case strings.Contains(req.Query, ":__typename"):
			_, _ = w.Write([]byte(`{"data":{"a0":"Query","a1":"Query","a2":"Query","a3":"Query","a4":"Query","a5":"Query","a6":"Query","a7":"Query","a8":"Query","a9":"Query"}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"ping":"pong"}}`))
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	ctx := sources.WithEnv(context.Background(), sources.Env{Auth: &sources.Auth{Headers: map[string]string{"Cookie": "sid=abc"}}})
	w := &WebSpec{Client: srv.Client()}
	s := &recSink{}
	if err := w.Collect(ctx, graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"medium graphql-introspection-enabled",
		"medium graphql-mutations-exposed",
		"high graphql-unauthenticated-query users",
		"low graphql-deep-query-accepted",
		"low graphql-alias-batching-accepted",
	} {
		if !s.hasFact("finding", want) {
			t.Errorf("expected GraphQL finding %q, facts=%+v", want, s.facts)
		}
	}
}
