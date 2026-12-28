package native

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/lab"
)

func TestSmartFuzzDetectsServerErrorsAndDebug(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "'"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Traceback (most recent call last):\n  File \"app.py\", line 1, in handler"))
		case len(q) > 4096:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("server error"))
		default:
			_, _ = w.Write([]byte("stable response"))
		}
	}))
	defer srv.Close()
	s := &recSink{}
	f := NewSmartFuzz()
	f.Client = srv.Client()
	if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/?q=hello"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high server-debug-trace q") {
		t.Errorf("expected debug trace finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "medium server-error-triggered q") {
		t.Errorf("expected server error finding, facts=%+v", s.facts)
	}
}

func TestSmartFuzzSkipsStableAndDynamicControls(t *testing.T) {
	stable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("same response for every input"))
	}))
	defer stable.Close()
	s := &recSink{}
	f := NewSmartFuzz()
	f.Client = stable.Client()
	if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: stable.URL + "/?q=hello"}, s); err != nil {
		t.Fatal(err)
	}
	for _, fact := range s.facts {
		if fact.key == "finding" {
			t.Errorf("stable control produced finding: %+v", fact)
		}
	}

	dynamic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(randomNonce()))
	}))
	defer dynamic.Close()
	s2 := &recSink{}
	f2 := NewSmartFuzz()
	f2.Client = dynamic.Client()
	if err := f2.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: dynamic.URL + "/?q=hello"}, s2); err != nil {
		t.Fatal(err)
	}
	for _, fact := range s2.facts {
		if fact.key == "finding" && strings.Contains(fact.value, "response-anomaly") {
			t.Errorf("dynamic control produced response anomaly: %+v", fact)
		}
	}
}

func TestSmartFuzzJSONTypeConfusion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "alice", "role": "user"})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := body["role"].(string); !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"role must be string"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()
	s := &recSink{}
	f := NewSmartFuzz()
	f.Client = srv.Client()
	if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/api/user"}, s); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, fact := range s.facts {
		if fact.key == "finding" && (strings.Contains(fact.value, "type-confusion role") || strings.Contains(fact.value, "server-error-triggered role")) {
			found = true
		}
	}
	if !found {
		t.Errorf("expected JSON type-confusion finding, facts=%+v", s.facts)
	}
}

func TestSmartFuzzFindsPlantedWebBugs(t *testing.T) {
	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	want := map[string]string{
		"/xss?q=hello":          "reflected-xss",
		"/sqli?id=1":            "sql-injection",
		"/download?file=readme": "path-traversal",
	}
	for path, class := range want {
		s := &recSink{}
		f := NewSmartFuzz()
		f.Client = srv.Client()
		if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + path}, s); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, fact := range s.facts {
			if fact.key == "finding" && strings.Contains(fact.value, class) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: expected %s finding, facts=%+v", path, class, s.facts)
		}
	}
	for _, path := range []string{"/safe?q=hello", "/safe-sqli?id=1", "/safe-download?file=readme.txt"} {
		s := &recSink{}
		f := NewSmartFuzz()
		f.Client = srv.Client()
		if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + path}, s); err != nil {
			t.Fatal(err)
		}
		for _, fact := range s.facts {
			if fact.key == "finding" {
				t.Errorf("safe control %s produced finding: %+v", path, fact)
			}
		}
	}
}

func TestSmartFuzzPathParamInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("panic: path parser failure"))
			return
		}
		_, _ = w.Write([]byte("user profile"))
	}))
	defer srv.Close()
	s := &recSink{}
	f := NewSmartFuzz()
	f.Client = srv.Client()
	if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: srv.URL + "/api/users/123"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "high server-debug-trace 123") {
		t.Errorf("expected path debug finding, facts=%+v", s.facts)
	}
}
