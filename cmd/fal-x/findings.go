package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/exploit"
	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/store"
)

// runFindings is the normalized finding lifecycle CLI: list, show, triage,
// chains and export.
func runFindings(ctx context.Context, args []string) error {
	action := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "list", "show", "triage", "chains", "export", "stats", "evidence":
			action, args = args[0], args[1:]
		default:
			return logging.Usagef("unknown findings action %q (expected list, show, triage, chains, export, stats or evidence)", args[0])
		}
	}
	switch action {
	case "list":
		return runFindingsList(ctx, args)
	case "show":
		return runFindingsShow(ctx, args)
	case "triage":
		return runFindingsTriage(ctx, args)
	case "chains":
		return runFindingsChains(ctx, args)
	case "export":
		return runFindingsExport(ctx, args)
	case "stats":
		return runFindingsStats(ctx, args)
	case "evidence":
		return runFindingsEvidence(ctx, args)
	}
	return nil
}

func runFindingsStats(ctx context.Context, args []string) error {
	fs := flagSet("findings stats")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := parseFlags(fs, "fal-x findings stats [--json]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("findings stats takes no positional arguments")
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var all []findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = findings.List(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	stats := findings.ComputeStats(all, findings.BuildChains(all))
	if *asJSON {
		b, err := json.MarshalIndent(stats, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	fmt.Printf("total=%d open=%d suppressed=%d chains=%d\n", stats.Total, stats.Open, stats.Suppressed, stats.Chains)
	printCounts("status", stats.ByStatus)
	printCounts("severity", stats.BySeverity)
	printCounts("confidence", stats.ByConfidence)
	printCounts("class", stats.ByClass)
	printCounts("source", stats.BySource)
	printCounts("chain severity", stats.ByChainSev)
	return nil
}

func printCounts(label string, counts map[string]int) {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	fmt.Printf("%s: %s\n", label, strings.Join(parts, " "))
}

func runFindingsEvidence(ctx context.Context, args []string) error {
	fs := flagSet("findings evidence")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := parseFlags(fs, "fal-x findings evidence <fingerprint|prefix> [--json]", args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return logging.Usagef("findings evidence needs exactly one finding fingerprint or prefix")
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var f findings.Finding
	var attempts []exploit.Attempt
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		f, err = findings.Get(ctx, tx, fs.Arg(0))
		if err != nil {
			return err
		}
		attempts, err = exploit.ListAttemptsByFingerprint(ctx, tx, f.Fingerprint)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	if *asJSON {
		b, err := json.MarshalIndent(struct {
			Finding  findings.Finding  `json:"finding"`
			Attempts []exploit.Attempt `json:"attempts"`
		}{f, attempts}, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	doc := findings.BuildDocument([]findings.Finding{f}, nil, time.Now())
	fmt.Print(findings.RenderMarkdown(doc))
	fmt.Printf("\n## Exploit attempts (%d)\n\n", len(attempts))
	for _, a := range attempts {
		fmt.Printf("### Attempt %d — %s — %s\n\n", a.ID, a.Verdict, a.Class)
		fmt.Printf("- Session: `%s`\n- Request: `%s %s`\n- Response: HTTP %d\n- Evidence: %s\n\n",
			a.SessionID, a.RequestMethod, a.RequestURL, a.ResponseStatus, a.Evidence)
		if a.RequestBody != "" {
			fmt.Printf("Request body:\n\n```\n%s\n```\n\n", a.RequestBody)
		}
		if a.ResponseBody != "" {
			fmt.Printf("Response body:\n\n```\n%s\n```\n\n", a.ResponseBody)
		}
	}
	return nil
}

func openFindingsScope(ctx context.Context, dsnFlag, orgFlag string) (*store.DB, *store.DB, error) {
	db, err := openDB(ctx, dsnFlag)
	if err != nil {
		return nil, nil, err
	}
	slug := orgSlug(orgFlag)
	id, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		db.Close()
		return nil, nil, logging.Runtimef("%v", err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		db.Close()
		return nil, nil, logging.Runtimef("%v", err)
	}
	return db, scoped, nil
}

func runFindingsList(ctx context.Context, args []string) error {
	fs := flagSet("findings list")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	status := fs.String("status", "", "filter by status")
	severity := fs.String("severity", "", "filter by severity")
	class := fs.String("class", "", "filter by normalized class")
	asset := fs.String("asset", "", "filter by asset substring")
	assignee := fs.String("assignee", "", "filter by assignee")
	source := fs.String("source", "", "filter by source substring")
	query := fs.String("q", "", "free-text search")
	confidence := fs.String("confidence", "", "filter by confidence (confirmed, likely, heuristic)")
	openOnly := fs.Bool("open", false, "exclude fixed and false-positive findings")
	suppressed := fs.String("suppressed", "", "filter suppressed state: yes or no")
	top := fs.Int("top", 0, "show at most N findings (0 = all)")
	asJSON := fs.Bool("json", false, "shorthand for --format json")
	format := fs.String("format", "table", "table, json or md")
	if err := parseFlags(fs, "fal-x findings list [--status s] [--severity s] [--class c] [--asset s] [--assignee s] [--q text] [--open] [--top N] [--format table|json|md]", args); err != nil {
		return err
	}
	if *asJSON {
		*format = "json"
	}
	switch *format {
	case "table", "json", "md":
	default:
		return logging.Usagef("unknown format %q (expected table, json or md)", *format)
	}
	if fs.NArg() != 0 {
		return logging.Usagef("findings list takes no positional arguments, got %q", fs.Arg(0))
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var all []findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = findings.List(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	filter := findings.Filter{
		Status: *status, Severity: *severity, Class: *class, Asset: *asset,
		Assignee: *assignee, Source: *source, Query: *query, OpenOnly: *openOnly,
	}
	out := make([]findings.Finding, 0, len(all))
	for _, f := range all {
		if !filter.Match(f) {
			continue
		}
		if *confidence != "" && !strings.EqualFold(f.Confidence, *confidence) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(*suppressed)) {
		case "yes", "true", "1":
			if !f.Suppressed {
				continue
			}
		case "no", "false", "0":
			if f.Suppressed {
				continue
			}
		}
		out = append(out, f)
	}
	if *top > 0 && len(out) > *top {
		out = out[:*top]
	}
	switch *format {
	case "json":
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	case "md":
		doc := findings.BuildDocument(out, nil, time.Now())
		_, err := os.Stdout.Write([]byte(findings.RenderMarkdown(doc)))
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "FINGERPRINT\tSEVERITY\tCONF\tSTATUS\tASSET\tCLASS\tFINDING")
	for _, f := range out {
		fp := f.Fingerprint
		if len(fp) > 12 {
			fp = fp[:12]
		}
		if f.Suppressed {
			fp += "!"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", fp, f.Severity, f.Confidence, f.Status, f.Asset, f.Class, f.Value)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return nil
}

func runFindingsShow(ctx context.Context, args []string) error {
	fs := flagSet("findings show")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	format := fs.String("format", "md", "md or json")
	if err := parseFlags(fs, "fal-x findings show <fingerprint|prefix> [--format md|json]", args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return logging.Usagef("findings show needs exactly one finding fingerprint or prefix")
	}
	switch *format {
	case "md", "json":
	default:
		return logging.Usagef("unknown format %q (expected md or json)", *format)
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var f findings.Finding
	var chains []findings.Chain
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		all, err := findings.List(ctx, tx)
		if err != nil {
			return err
		}
		f, err = findings.Get(ctx, tx, fs.Arg(0))
		if err != nil {
			return err
		}
		for _, ch := range findings.BuildChains(all) {
			for _, s := range ch.Steps {
				if s.Fingerprint == f.Fingerprint {
					chains = append(chains, ch)
					break
				}
			}
		}
		return nil
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	if *format == "json" {
		b, err := json.MarshalIndent(struct {
			Finding findings.Finding `json:"finding"`
			Chains  []findings.Chain `json:"chains"`
		}{f, chains}, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	doc := findings.BuildDocument([]findings.Finding{f}, chains, time.Now())
	_, err = os.Stdout.Write([]byte(findings.RenderMarkdown(doc)))
	return err
}

func runFindingsTriage(ctx context.Context, args []string) error {
	fs := flagSet("findings triage")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	status := fs.String("status", "", "open, confirmed, false-positive, accepted-risk, fixed or regressed")
	assignee := fs.String("assignee", "", "assignee name")
	notes := fs.String("notes", "", "triage notes")
	due := fs.String("due", "", "due date YYYY-MM-DD (empty clears)")
	suppress := fs.Bool("suppress", false, "suppress this finding")
	unsuppress := fs.Bool("unsuppress", false, "remove suppression")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := parseFlags(fs, "fal-x findings triage <fingerprint|prefix> [--status s] [--assignee a] [--notes text] [--due YYYY-MM-DD] [--suppress|--unsuppress]", args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return logging.Usagef("findings triage needs exactly one finding fingerprint or prefix")
	}
	if *suppress && *unsuppress {
		return logging.Usagef("--suppress and --unsuppress cannot be combined")
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	patch := findings.TriagePatch{}
	changed := false
	if visited["status"] {
		patch.Status = status
		changed = true
	}
	if visited["assignee"] {
		patch.Assignee = assignee
		changed = true
	}
	if visited["notes"] {
		patch.Notes = notes
		changed = true
	}
	if visited["due"] {
		patch.DueDate = due
		changed = true
	}
	if visited["suppress"] && *suppress {
		t := true
		patch.Suppressed = &t
		changed = true
	}
	if visited["unsuppress"] && *unsuppress {
		f := false
		patch.Suppressed = &f
		changed = true
	}
	if !changed {
		return logging.Usagef("findings triage needs at least one change flag (--status, --assignee, --notes, --due, --suppress or --unsuppress)")
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var updated findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		updated, err = findings.ApplyTriage(ctx, tx, fs.Arg(0), patch)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	if *asJSON {
		b, err := json.MarshalIndent(updated, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, err = os.Stdout.Write(append(b, '\n'))
		return err
	}
	fmt.Printf("updated %s: status=%s confidence=%s assignee=%q suppressed=%v\n",
		updated.Fingerprint[:12], updated.Status, updated.Confidence, updated.Assignee, updated.Suppressed)
	return nil
}

func runFindingsChains(ctx context.Context, args []string) error {
	fs := flagSet("findings chains")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	format := fs.String("format", "table", "table, md or json")
	out := fs.String("out", "", "write md or json to this file")
	if err := parseFlags(fs, "fal-x findings chains [--format table|md|json] [--out file]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("findings chains takes no positional arguments")
	}
	switch *format {
	case "table", "md", "json":
	default:
		return logging.Usagef("unknown format %q (expected table, md or json)", *format)
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var all []findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = findings.List(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	chains := findings.BuildChains(all)
	switch *format {
	case "json":
		b, err := json.MarshalIndent(chains, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		return writeOut(*out, append(b, '\n'))
	case "md":
		doc := findings.BuildDocument(all, chains, time.Now())
		return writeOut(*out, []byte(findings.RenderMarkdown(doc)))
	}
	if len(chains) == 0 {
		fmt.Println("no attack chains found")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSEVERITY\tCONF\tHOST\tCHAIN")
	for _, c := range chains {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.ID, c.Severity, c.Confidence, c.Host, c.Title)
	}
	return w.Flush()
}

func runFindingsExport(ctx context.Context, args []string) error {
	fs := flagSet("findings export")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	format := fs.String("format", "md", "md, html, json or csv")
	out := fs.String("out", "", "write the report to this file")
	status := fs.String("status", "", "filter by status")
	severity := fs.String("severity", "", "filter by severity")
	class := fs.String("class", "", "filter by normalized class")
	asset := fs.String("asset", "", "filter by asset substring")
	openOnly := fs.Bool("open", false, "exclude fixed and false-positive findings")
	webhook := fs.String("webhook", "", "POST the JSON export document to this URL")
	github := fs.String("github", "", "create GitHub issues in owner/repo (needs GITHUB_TOKEN or GH_TOKEN)")
	jira := fs.String("jira", "", "create Jira issues in this project key (needs JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN)")
	dryRun := fs.Bool("dry-run", false, "print remote export targets without sending requests")
	if err := parseFlags(fs, "fal-x findings export [--format md|html|json|csv] [--out file] [--open] [--status s] [--webhook url] [--github owner/repo] [--jira PROJECT] [--dry-run]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("findings export takes no positional arguments")
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	var all []findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = findings.List(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	filter := findings.Filter{Status: *status, Severity: *severity, Class: *class, Asset: *asset, OpenOnly: *openOnly}
	filtered := make([]findings.Finding, 0, len(all))
	for _, f := range all {
		if filter.Match(f) {
			filtered = append(filtered, f)
		}
	}
	chains := findings.BuildChains(all)
	doc := findings.BuildDocument(filtered, chains, time.Now())
	rendered, err := findings.RenderReport(doc, *format)
	if err != nil {
		return logging.Usagef("%v", err)
	}
	if err := writeOut(*out, rendered); err != nil {
		return err
	}
	// Remote export only sends active findings that have not been dismissed.
	tickets := make([]findings.Ticket, 0, len(filtered))
	for _, f := range filtered {
		if f.Suppressed || f.Status == findings.StatusFixed || f.Status == findings.StatusFalsePos || f.Status == findings.StatusAcceptedRisk {
			continue
		}
		tickets = append(tickets, findings.TicketFor(f))
	}
	client := &http.Client{Timeout: 15 * time.Second}
	if *webhook != "" {
		if *dryRun {
			fmt.Printf("would POST export document (%d findings) to %s\n", len(doc.Findings), *webhook)
		} else if err := pushWebhook(ctx, client, *webhook, doc); err != nil {
			return logging.Runtimef("webhook export: %v", err)
		}
	}
	if *github != "" {
		if err := pushGitHub(ctx, client, *github, tickets, *dryRun); err != nil {
			return logging.Runtimef("github export: %v", err)
		}
	}
	if *jira != "" {
		if err := pushJira(ctx, client, *jira, tickets, *dryRun); err != nil {
			return logging.Runtimef("jira export: %v", err)
		}
	}
	return nil
}

func pushWebhook(ctx context.Context, client *http.Client, target string, doc findings.Document) error {
	body, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "fal-x")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func pushGitHub(ctx context.Context, client *http.Client, repo string, tickets []findings.Ticket, dryRun bool) error {
	if !strings.Contains(repo, "/") {
		return fmt.Errorf("--github needs owner/repo, got %q", repo)
	}
	token := firstEnv("GITHUB_TOKEN", "GH_TOKEN")
	if dryRun {
		fmt.Printf("would create %d GitHub issue(s) in %s\n", len(tickets), repo)
		return nil
	}
	if token == "" {
		return fmt.Errorf("GITHUB_TOKEN or GH_TOKEN is required")
	}
	base := strings.TrimRight(os.Getenv("FALX_GITHUB_API"), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	endpoint := base + "/repos/" + repo + "/issues"
	for _, t := range tickets {
		payload := map[string]any{"title": t.Title, "body": t.Body, "labels": t.Labels}
		b, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "fal-x")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("GitHub returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return nil
}

func pushJira(ctx context.Context, client *http.Client, project string, tickets []findings.Ticket, dryRun bool) error {
	if dryRun {
		fmt.Printf("would create %d Jira issue(s) in project %s\n", len(tickets), project)
		return nil
	}
	base := strings.TrimRight(firstEnv("JIRA_BASE_URL", "FALX_JIRA_URL"), "/")
	email := firstEnv("JIRA_EMAIL", "JIRA_USER")
	token := firstEnv("JIRA_API_TOKEN", "JIRA_TOKEN")
	if base == "" || token == "" {
		return fmt.Errorf("JIRA_BASE_URL and JIRA_API_TOKEN are required")
	}
	endpoint := base + "/rest/api/2/issue"
	for _, t := range tickets {
		payload := map[string]any{"fields": map[string]any{
			"project":     map[string]string{"key": project},
			"summary":     t.Title,
			"description": t.Body,
			"issuetype":   map[string]string{"name": "Bug"},
		}}
		b, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "fal-x")
		if email != "" {
			req.SetBasicAuth(email, token)
		} else {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("Jira returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}
