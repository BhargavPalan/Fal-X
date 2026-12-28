package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/store"
)

type ticketLinkRecord struct {
	Fingerprint string
	Provider    string
	Target      string
	TicketID    string
	TicketURL   string
	Status      string
}

func ticketKey(provider, target, fingerprint string) string {
	return provider + "\x00" + target + "\x00" + fingerprint
}

func loadTicketLinks(ctx context.Context, scoped *store.DB, provider, target string) (map[string]ticketLinkRecord, error) {
	out := map[string]ticketLinkRecord{}
	err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT fingerprint, provider, target, ticket_id, ticket_url, status
			FROM ticket_link WHERE provider = $1 AND target = $2`, provider, target)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ticketLinkRecord
			if err := rows.Scan(&r.Fingerprint, &r.Provider, &r.Target, &r.TicketID, &r.TicketURL, &r.Status); err != nil {
				return err
			}
			out[ticketKey(r.Provider, r.Target, r.Fingerprint)] = r
		}
		return rows.Err()
	})
	return out, err
}

func upsertTicketLink(ctx context.Context, scoped *store.DB, r ticketLinkRecord) error {
	return scoped.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO ticket_link (org_id, fingerprint, provider, target, ticket_id, ticket_url, status, updated_at)
			VALUES (current_org_id(), $1, $2, $3, $4, $5, $6, now())
			ON CONFLICT (org_id, fingerprint, provider, target)
			DO UPDATE SET ticket_id = EXCLUDED.ticket_id, ticket_url = EXCLUDED.ticket_url,
			              status = EXCLUDED.status, updated_at = now()`,
			r.Fingerprint, r.Provider, r.Target, r.TicketID, r.TicketURL, r.Status)
		return err
	})
}

func findingClosed(f findings.Finding) bool {
	return f.Suppressed || f.Status == findings.StatusFixed || f.Status == findings.StatusFalsePos || f.Status == findings.StatusAcceptedRisk
}

type githubIssueResponse struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

func exportGitHub(ctx context.Context, scoped *store.DB, client *http.Client, repo string, filtered []findings.Finding, dryRun bool) error {
	if !strings.Contains(repo, "/") {
		return fmt.Errorf("--github needs owner/repo, got %q", repo)
	}
	links, err := loadTicketLinks(ctx, scoped, "github", repo)
	if err != nil {
		return err
	}
	token := firstEnv("GITHUB_TOKEN", "GH_TOKEN")
	base := strings.TrimRight(os.Getenv("FALX_GITHUB_API"), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	create, created, updated, closedCount := 0, 0, 0, 0
	for _, f := range filtered {
		link, has := links[ticketKey("github", repo, f.Fingerprint)]
		closed := findingClosed(f)
		desired := "open"
		if closed {
			desired = "closed"
		}
		if has {
			if link.Status == desired {
				continue
			}
			if dryRun {
				updated++
				continue
			}
			if token == "" {
				return fmt.Errorf("GITHUB_TOKEN or GH_TOKEN is required")
			}
			payload := map[string]any{"state": desired}
			b, _ := json.Marshal(payload)
			endpoint := base + "/repos/" + repo + "/issues/" + link.TicketID
			req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(b)) //nolint:gosec // GitHub API base is operator-configured
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("User-Agent", "fal-x")
			resp, err := client.Do(req) //nolint:gosec // request is built from the configured GitHub endpoint
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fmt.Errorf("GitHub update returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			}
			link.Status = desired
			if err := upsertTicketLink(ctx, scoped, link); err != nil {
				return err
			}
			updated++
			if closed {
				closedCount++
			}
			continue
		}
		if closed {
			continue
		}
		create++
		if dryRun {
			continue
		}
		if token == "" {
			return fmt.Errorf("GITHUB_TOKEN or GH_TOKEN is required")
		}
		t := findings.TicketFor(f)
		payload := map[string]any{"title": t.Title, "body": t.Body, "labels": t.Labels}
		b, _ := json.Marshal(payload)
		endpoint := base + "/repos/" + repo + "/issues"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b)) //nolint:gosec // GitHub API base is operator-configured
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "fal-x")
		resp, err := client.Do(req) //nolint:gosec // request is built from the configured GitHub endpoint
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("GitHub returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var createdResp githubIssueResponse
		_ = json.Unmarshal(body, &createdResp)
		if createdResp.Number > 0 {
			rec := ticketLinkRecord{
				Fingerprint: f.Fingerprint, Provider: "github", Target: repo,
				TicketID: strconv.Itoa(createdResp.Number), TicketURL: createdResp.HTMLURL,
				Status: "open",
			}
			if err := upsertTicketLink(ctx, scoped, rec); err != nil {
				return err
			}
			links[ticketKey("github", repo, f.Fingerprint)] = rec
		}
		created++
	}
	_ = updated
	if dryRun {
		fmt.Printf("would create %d GitHub issue(s), update %d and close %d in %s\n", create, updated, closedCount, repo)
	} else if created+updated > 0 {
		logging.Ok("GitHub: %d issue(s) created, %d updated (%d closed) in %s", created, updated, closedCount, repo)
	}
	return nil
}

type jiraCreateResponse struct {
	Key  string `json:"key"`
	Self string `json:"self"`
}

type jiraTransitionsResponse struct {
	Transitions []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		To   struct {
			Name string `json:"name"`
		} `json:"to"`
	} `json:"transitions"`
}

func jiraRequest(ctx context.Context, client *http.Client, method, url string, payload any, token, email string) ([]byte, int, error) {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "fal-x")
	if email != "" {
		req.SetBasicAuth(email, token)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return raw, resp.StatusCode, nil
}

func exportJira(ctx context.Context, scoped *store.DB, client *http.Client, project string, filtered []findings.Finding, dryRun bool) error {
	base := strings.TrimRight(firstEnv("JIRA_BASE_URL", "FALX_JIRA_URL"), "/")
	email := firstEnv("JIRA_EMAIL", "JIRA_USER")
	token := firstEnv("JIRA_API_TOKEN", "JIRA_TOKEN")
	links, err := loadTicketLinks(ctx, scoped, "jira", project)
	if err != nil {
		return err
	}
	created, updated, closedCount := 0, 0, 0
	for _, f := range filtered {
		link, has := links[ticketKey("jira", project, f.Fingerprint)]
		closed := findingClosed(f)
		desired := "open"
		if closed {
			desired = "closed"
		}
		if has {
			if link.Status == desired || dryRun {
				if dryRun && link.Status != desired {
					updated++
				}
				continue
			}
			if base == "" || token == "" {
				return fmt.Errorf("JIRA_BASE_URL and JIRA_API_TOKEN are required")
			}
			if err := jiraTransition(ctx, client, base, link.TicketID, desired, email, token); err != nil {
				logging.Warn("Jira transition %s: %v", link.TicketID, err)
				continue
			}
			link.Status = desired
			if err := upsertTicketLink(ctx, scoped, link); err != nil {
				return err
			}
			updated++
			if closed {
				closedCount++
			}
			continue
		}
		if closed || dryRun {
			if !closed {
				created++
			}
			continue
		}
		if base == "" || token == "" {
			return fmt.Errorf("JIRA_BASE_URL and JIRA_API_TOKEN are required")
		}
		t := findings.TicketFor(f)
		payload := map[string]any{"fields": map[string]any{
			"project":     map[string]string{"key": project},
			"summary":     t.Title,
			"description": t.Body,
			"issuetype":   map[string]string{"name": "Bug"},
		}}
		raw, status, err := jiraRequest(ctx, client, http.MethodPost, base+"/rest/api/2/issue", payload, token, email)
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("jira returned HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}
		var cr jiraCreateResponse
		_ = json.Unmarshal(raw, &cr)
		if cr.Key != "" {
			rec := ticketLinkRecord{
				Fingerprint: f.Fingerprint, Provider: "jira", Target: project,
				TicketID: cr.Key, TicketURL: base + "/browse/" + cr.Key, Status: "open",
			}
			if err := upsertTicketLink(ctx, scoped, rec); err != nil {
				return err
			}
			links[ticketKey("jira", project, f.Fingerprint)] = rec
		}
		created++
	}
	if dryRun {
		fmt.Printf("would create %d Jira issue(s), update %d and close %d in project %s\n", created, updated, closedCount, project)
	} else if created+updated > 0 {
		logging.Ok("Jira: %d issue(s) created, %d updated (%d closed) in %s", created, updated, closedCount, project)
	}
	return nil
}

func jiraTransition(ctx context.Context, client *http.Client, base, issueKey, desired, email, token string) error {
	raw, status, err := jiraRequest(ctx, client, http.MethodGet, base+"/rest/api/2/issue/"+issueKey+"/transitions", nil, token, email)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("list transitions HTTP %d", status)
	}
	var tr jiraTransitionsResponse
	if err := json.Unmarshal(raw, &tr); err != nil {
		return err
	}
	var want []string
	if desired == "closed" {
		want = []string{"done", "closed", "resolved", "complete", "completed"}
	} else {
		want = []string{"reopen", "open", "to do", "todo", "backlog", "in progress"}
	}
	id := ""
	for _, cand := range want {
		for _, t := range tr.Transitions {
			if strings.EqualFold(t.Name, cand) || strings.EqualFold(t.To.Name, cand) {
				id = t.ID
				break
			}
		}
		if id != "" {
			break
		}
	}
	if id == "" {
		return fmt.Errorf("no matching transition for %s", desired)
	}
	payload := map[string]any{"transition": map[string]string{"id": id}}
	raw, status, err = jiraRequest(ctx, client, http.MethodPost, base+"/rest/api/2/issue/"+issueKey+"/transitions", payload, token, email)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("transition HTTP %d: %s", status, strings.TrimSpace(string(raw)))
	}
	return nil
}
