package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestTicketLinkWriteBackGitHubAndJira(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	slug := fmt.Sprintf("ticket-test-%d", time.Now().UnixNano())
	id, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	githubStates := map[string]string{}
	jiraStates := map[string]string{}
	created := 0
	jiraCreated := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/issues":
			created++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"number": created, "html_url": "https://github.test/issues/1"})
			githubStates[fmt.Sprintf("%d", created)] = "open"
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/o/r/issues/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimPrefix(r.URL.Path, "/repos/o/r/issues/")
			githubStates[id] = body["state"].(string)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
			jiraCreated++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"key": fmt.Sprintf("SEC-%d", jiraCreated), "self": srvURL(r) + "/rest/api/2/issue/SEC-1"})
			jiraStates[fmt.Sprintf("SEC-%d", jiraCreated)] = "open"
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/transitions"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"transitions":[{"id":"31","name":"Done","to":{"name":"Done"}},{"id":"11","name":"Reopen","to":{"name":"Open"}}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/transitions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"), "/transitions")
			jiraStates[id] = "closed"
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("FALX_GITHUB_API", srv.URL)
	t.Setenv("GITHUB_TOKEN", "gh-token")
	t.Setenv("JIRA_BASE_URL", srv.URL)
	t.Setenv("JIRA_EMAIL", "jira@example.test")
	t.Setenv("JIRA_API_TOKEN", "jira-token")

	f := findings.Finding{
		Fingerprint: "fp-writeback", Asset: "https://a.test", Template: "sql-injection q",
		Value: "high sql-injection q", Severity: "high", Class: "sql-injection",
		Status: findings.StatusOpen, Confidence: "confirmed", Remediation: "fix",
	}
	if err := exportGitHub(ctx, scoped, srv.Client(), "o/r", []findings.Finding{f}, false); err != nil {
		t.Fatalf("create GitHub: %v", err)
	}
	if err := exportJira(ctx, scoped, srv.Client(), "SEC", []findings.Finding{f}, false); err != nil {
		t.Fatalf("create Jira: %v", err)
	}
	links, err := loadTicketLinks(ctx, scoped, "github", "o/r")
	if err != nil || len(links) != 1 {
		t.Fatalf("github links = %+v err=%v", links, err)
	}
	jlinks, err := loadTicketLinks(ctx, scoped, "jira", "SEC")
	if err != nil || len(jlinks) != 1 {
		t.Fatalf("jira links = %+v err=%v", jlinks, err)
	}

	f.Status = findings.StatusFixed
	if err := exportGitHub(ctx, scoped, srv.Client(), "o/r", []findings.Finding{f}, false); err != nil {
		t.Fatalf("close GitHub: %v", err)
	}
	if err := exportJira(ctx, scoped, srv.Client(), "SEC", []findings.Finding{f}, false); err != nil {
		t.Fatalf("close Jira: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if githubStates["1"] != "closed" {
		t.Errorf("GitHub issue state = %q, want closed", githubStates["1"])
	}
	if jiraStates["SEC-1"] != "closed" {
		t.Errorf("Jira issue state = %q, want closed", jiraStates["SEC-1"])
	}
}

func srvURL(r *http.Request) string { return "http://" + r.Host }
