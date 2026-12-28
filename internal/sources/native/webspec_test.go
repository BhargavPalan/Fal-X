package native

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func testGet(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil) //nolint:gosec // test helper fetches fixture-controlled URLs
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req) //nolint:gosec // test helper intentionally fetches fixture URLs
}

func TestWebSpecProbesOpenAPIJSONFieldsSafely(t *testing.T) {
	deleteHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("home"))
		case "/openapi.json":
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"x"},"paths":{
				"/search":{"post":{"parameters":[{"name":"q","in":"query"}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"query":{"type":"string"},"url":{"type":"string"}}}}}}}},
				"/delete":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"}}}}}}}}
			}}`))
		case "/search":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			q, _ := body["query"].(string)
			switch {
			case strings.Contains(q, xssMarker):
				_, _ = w.Write([]byte("<html><body>" + q + "</body></html>"))
			case strings.Contains(q, "'"):
				http.Error(w, "Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax", http.StatusInternalServerError)
			default:
				if target, _ := body["url"].(string); target != "" {
					req, reqErr := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
					if reqErr == nil {
						if resp, err := http.DefaultClient.Do(req); err == nil { //nolint:gosec // test fixture deliberately fetches the callback URL
							_ = resp.Body.Close()
						}
					}
				}
				_, _ = w.Write([]byte("ok"))
			}
		case "/delete":
			deleteHits++
			_, _ = w.Write([]byte("deleted"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	w := &WebSpec{Client: srv.Client()}
	s := &recSink{}
	if err := w.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"high reflected-xss query",
		"high sql-injection query",
		"high ssrf url",
	} {
		if !s.hasFact("finding", want) {
			t.Errorf("expected OpenAPI JSON finding %q, facts=%+v", want, s.facts)
		}
	}
	if deleteHits != 0 {
		t.Errorf("non-safe OpenAPI operation must not be probed, hits=%d", deleteHits)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/search?q=test") {
		t.Errorf("expected query parameter URL from OpenAPI, entities=%+v", s.entities)
	}
}

func TestWebSpecFindsGraphQLAndOpenAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/graphql" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case r.URL.Path == "/swagger.json":
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","info":{"title":"x"},"paths":{"/users":{},"/admin":{},"/users/{id}":{},"/createdb":{}}}`))
		case r.URL.Path == "/":
			_, _ = w.Write([]byte("home"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	w := &WebSpec{Client: srv.Client()}
	s := &recSink{}
	if err := w.Collect(context.Background(), graph.Entity{Type: graph.TypeHost, Key: host}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium graphql-introspection-enabled") {
		t.Errorf("expected graphql introspection finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "low exposed-api-spec") {
		t.Errorf("expected exposed-api-spec finding, facts=%+v", s.facts)
	}
	if !s.hasEntity(graph.TypeEndpoint, "/users") || !s.hasEntity(graph.TypeEndpoint, "/admin") {
		t.Errorf("expected spec paths as endpoints, entities=%+v", s.entities)
	}
	if !s.hasEntity(graph.TypeURL, srv.URL+"/users") || !s.hasEntity(graph.TypeURL, srv.URL+"/users/1") {
		t.Errorf("expected spec paths as concrete URLs, entities=%+v", s.entities)
	}
	if s.hasEntity(graph.TypeURL, srv.URL+"/createdb") {
		t.Errorf("state-changing spec path must not be materialised as URL, entities=%+v", s.entities)
	}
}
