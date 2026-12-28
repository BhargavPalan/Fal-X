package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

func TestFindingsCommandUsage(t *testing.T) {
	t.Setenv("FALX_DSN", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PGDSN", "")

	if err := runSubcommand(t, "findings", []string{"bogus"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("unknown action exit = %d (%v)", exitCode(err), err)
	}
	if err := runSubcommand(t, "findings", []string{"show"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("show without ref exit = %d (%v)", exitCode(err), err)
	}
	if err := runSubcommand(t, "findings", []string{"triage", "abc"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("triage without change flags exit = %d (%v)", exitCode(err), err)
	}
	for _, args := range [][]string{{"list"}, {"show", "abc"}, {"triage", "abc", "--status", "open"}, {"chains"}, {"export"}} {
		err := runSubcommand(t, "findings", args)
		if exitCode(err) != logging.StatusUsage || !strings.Contains(err.Error(), "FALX_DSN") {
			t.Errorf("findings %v without DSN: exit %d (%v)", args, exitCode(err), err)
		}
	}
	if err := runSubcommand(t, "findings", []string{"--help"}); !errors.Is(err, errHelp) {
		t.Errorf("findings --help returned %v", err)
	}
}

func TestServeDetailedFindingsAndChains(t *testing.T) {
	rep := sampleReport()
	rep.Detailed = []findings.Finding{
		{Fingerprint: "aaa111", Asset: "https://app.test/.env", Value: "high exposed-env-file", Severity: "high", Class: "exposed-env", Confidence: "confirmed", Status: findings.StatusOpen},
		{Fingerprint: "bbb222", Asset: "https://app.test/search", Value: "high sql-injection q", Severity: "high", Class: "sql-injection", Confidence: "confirmed", Status: findings.StatusConfirmed},
	}
	rep.Chains = []findings.Chain{{ID: "chain1", Title: "Injection with secrets", Severity: "critical", Host: "app.test"}}
	h := newAPIHandler(func(context.Context) (*graphReport, error) { return rep, nil }, "test")

	rec := serveGET(t, h, http.MethodGet, "/api/v1/findings/detailed?status=open")
	if rec.Code != http.StatusOK {
		t.Fatalf("detailed status = %d: %s", rec.Code, rec.Body.String())
	}
	var list []findings.Finding
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("detailed not JSON: %v", err)
	}
	if len(list) != 1 || list[0].Fingerprint != "aaa111" {
		t.Errorf("filtered detailed = %+v", list)
	}

	rec = serveGET(t, h, http.MethodGet, "/api/v1/findings/bbb")
	if rec.Code != http.StatusOK {
		t.Fatalf("finding detail status = %d: %s", rec.Code, rec.Body.String())
	}
	var one findings.Finding
	if err := json.Unmarshal(rec.Body.Bytes(), &one); err != nil || one.Fingerprint != "bbb222" {
		t.Errorf("finding detail = %+v (%v)", one, err)
	}
	if rec := serveGET(t, h, http.MethodGet, "/api/v1/findings/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("missing finding status = %d, want 404", rec.Code)
	}

	rec = serveGET(t, h, http.MethodGet, "/api/v1/chains")
	if rec.Code != http.StatusOK {
		t.Fatalf("chains status = %d", rec.Code)
	}
	var chains []findings.Chain
	if err := json.Unmarshal(rec.Body.Bytes(), &chains); err != nil || len(chains) != 1 || chains[0].ID != "chain1" {
		t.Errorf("chains = %+v (%v)", chains, err)
	}
	rec = serveGET(t, h, http.MethodGet, "/api/v1/stats")
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d", rec.Code)
	}
	var stats findings.Stats
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil || stats.Total != 2 || stats.Chains != 1 {
		t.Errorf("stats = %+v (%v)", stats, err)
	}

	empty := newAPIHandler(func(context.Context) (*graphReport, error) {
		return newGraphReport(nil, nil, nil, reportWhen), nil
	}, "test")
	for _, path := range []string{"/api/v1/findings/detailed", "/api/v1/chains"} {
		rec := serveGET(t, empty, http.MethodGet, path)
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("%s empty body = %q, want []", path, rec.Body.String())
		}
	}
}

func TestExportWebhookAndDryRun(t *testing.T) {
	var got findings.Document
	var called int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	doc := findings.BuildDocument([]findings.Finding{{Fingerprint: "fp1", Asset: "https://a.test", Value: "high sql-injection q", Severity: "high", Class: "sql-injection", Status: findings.StatusOpen, Confidence: "confirmed", Remediation: "fix"}}, nil, reportWhen)
	if err := pushWebhook(context.Background(), srv.Client(), srv.URL, doc); err != nil {
		t.Fatalf("pushWebhook: %v", err)
	}
	if called != 1 || len(got.Findings) != 1 || got.Findings[0].Fingerprint != "fp1" {
		t.Errorf("webhook received %+v (calls=%d)", got, called)
	}
}

func TestPushGitHubAndJiraPayloads(t *testing.T) {
	var githubTitles, jiraKeys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/issues":
			if r.Header.Get("Authorization") != "Bearer gh-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body struct {
				Title  string   `json:"title"`
				Body   string   `json:"body"`
				Labels []string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			githubTitles = append(githubTitles, body.Title)
			if !strings.Contains(body.Body, "Remediation") || len(body.Labels) == 0 {
				http.Error(w, "incomplete", http.StatusBadRequest)
			}
		case "/rest/api/2/issue":
			u, p, ok := r.BasicAuth()
			if !ok || u != "jira@example.test" || p != "jira-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body struct {
				Fields struct {
					Project struct {
						Key string `json:"key"`
					} `json:"project"`
					Summary string `json:"summary"`
				} `json:"fields"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			jiraKeys = append(jiraKeys, body.Fields.Project.Key+"|"+body.Fields.Summary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("GITHUB_TOKEN", "gh-token")
	t.Setenv("FALX_GITHUB_API", srv.URL)
	t.Setenv("JIRA_BASE_URL", srv.URL)
	t.Setenv("JIRA_EMAIL", "jira@example.test")
	t.Setenv("JIRA_API_TOKEN", "jira-token")
	ticket := findings.TicketFor(findings.Finding{
		Fingerprint: "fp1", Asset: "https://a.test", Value: "high sql-injection q", Severity: "high",
		Class: "sql-injection", Status: findings.StatusOpen, Remediation: "fix", Evidence: []string{"err"},
	})
	if err := pushGitHub(context.Background(), srv.Client(), "o/r", []findings.Ticket{ticket}, false); err != nil {
		t.Fatalf("pushGitHub: %v", err)
	}
	if err := pushJira(context.Background(), srv.Client(), "SEC", []findings.Ticket{ticket}, false); err != nil {
		t.Fatalf("pushJira: %v", err)
	}
	if len(githubTitles) != 1 || !strings.Contains(githubTitles[0], "sql-injection") {
		t.Errorf("github titles = %v", githubTitles)
	}
	if len(jiraKeys) != 1 || !strings.HasPrefix(jiraKeys[0], "SEC|") {
		t.Errorf("jira issues = %v", jiraKeys)
	}
	if err := pushGitHub(context.Background(), srv.Client(), "badrepo", []findings.Ticket{ticket}, false); err == nil {
		t.Error("invalid repo should fail")
	}
}
