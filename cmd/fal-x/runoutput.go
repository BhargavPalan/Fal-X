package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/engine"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/prioritize"
	"github.com/BhargavPalan/Fal-X/internal/store"
	"github.com/BhargavPalan/Fal-X/internal/util"
)

// runOutputMeta is the context a scan writes into its run directory.
type runOutputMeta struct {
	OutputRoot  string
	Target      string
	Label       string
	Stamp       string
	Started     time.Time
	Ended       time.Time
	Mode        string
	Org         string
	Scope       string
	Seeds       []graph.Seed
	Stats       engine.Stats
	BudgetLimit int
}

// The stage directory names match the established output layout so existing
// tooling and humans reading a run directory find the same tree.
const (
	outRootsDir   = "1-roots"
	outSubsDir    = "2-subs"
	outResolveDir = "3-resolve"
	outPortsDir   = "4-ports"
	outHTTPDir    = "5-http"
	outContentDir = "6-content"
	outScanDir    = "7-scan"
	outLogsDir    = "logs"
)

type runManifest struct {
	RunID          string         `json:"run_id"`
	Target         string         `json:"target"`
	Label          string         `json:"label"`
	Stamp          string         `json:"stamp"`
	StartedAt      string         `json:"started_at"`
	EndedAt        string         `json:"ended_at,omitempty"`
	Mode           string         `json:"mode,omitempty"`
	Org            string         `json:"org,omitempty"`
	ScopeAllowlist string         `json:"scope_allowlist"`
	ScopeDenylist  string         `json:"scope_denylist"`
	Stats          map[string]int `json:"stats,omitempty"`
	EntityCounts   map[string]int `json:"entity_counts,omitempty"`
}

type stageRecord struct {
	Name            string `json:"name"`
	Status          string `json:"status"`
	ExitCode        int    `json:"exit_code"`
	DurationSeconds int64  `json:"duration_seconds"`
	Inputs          int    `json:"inputs"`
	Outputs         int    `json:"outputs"`
	Note            string `json:"note"`
}

type stagesDoc struct {
	SchemaVersion        int           `json:"schema_version"`
	RunID                string        `json:"run_id"`
	Stages               []stageRecord `json:"stages"`
	Failed               int           `json:"failed"`
	TotalDurationSeconds int64         `json:"total_duration_seconds"`
}

type findingDoc struct {
	Asset        string   `json:"asset"`
	Kind         string   `json:"kind,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	Template     string   `json:"template,omitempty"`
	CVE          string   `json:"cve,omitempty"`
	Value        string   `json:"value"`
	Source       string   `json:"source,omitempty"`
	Criticality  int      `json:"criticality,omitempty"`
	Evidence     []string `json:"evidence,omitempty"`
	Reproduction string   `json:"reproduction,omitempty"`
}

type coverageDoc struct {
	SchemaVersion      int            `json:"schema_version"`
	SourcesRun         map[string]int `json:"sources_run"`
	SkippedUnavailable int            `json:"skipped_unavailable"`
	SkippedMode        int            `json:"skipped_mode"`
	SkippedScope       int            `json:"skipped_scope"`
	SkippedDepth       int            `json:"skipped_depth"`
	SkippedFanout      int            `json:"skipped_fanout"`
	BudgetLimit        int            `json:"budget_limit"`
	BudgetUsed         int            `json:"budget_used"`
	BudgetCut          int            `json:"budget_cut"`
	Failed             int            `json:"failed"`
}

// writeRunOutput materializes the tenant's graph into the structured output
// directory:
//
//	<root>/<label>/<stamp>/
//	  run.json  stages.json
//	  1-roots/roots.txt  2-subs/subdomains.txt  3-resolve/{resolved,ips,dns}.txt
//	  4-ports/open.txt  5-http/http.txt  6-content/{urls,endpoints}.txt
//	  7-scan/findings.json  logs/
//
// Empty files are written for stages that found nothing, matching the layout's
// rule that an empty output differs from a missing one.
func writeRunOutput(ctx context.Context, db *store.DB, meta runOutputMeta) (string, error) {
	root := meta.OutputRoot
	if root == "" {
		root = "output"
	}
	if meta.Label == "" {
		meta.Label = sanitiseLabel(meta.Target)
	}
	if meta.Stamp == "" {
		meta.Stamp = util.RunStamp(meta.Started)
	}
	runID := meta.Stamp + "-" + meta.Label
	runDir := filepath.Join(root, meta.Label, meta.Stamp)
	if _, err := os.Stat(runDir); err == nil {
		for i := 2; ; i++ {
			cand := filepath.Join(root, meta.Label, fmt.Sprintf("%s-%d", meta.Stamp, i))
			if _, err := os.Stat(cand); err != nil {
				runDir = cand
				runID = meta.Stamp + "-" + meta.Label + fmt.Sprintf("-%d", i)
				break
			}
		}
	}
	dirs := []string{
		filepath.Join(runDir, outRootsDir),
		filepath.Join(runDir, outSubsDir),
		filepath.Join(runDir, outResolveDir),
		filepath.Join(runDir, outPortsDir),
		filepath.Join(runDir, outHTTPDir),
		filepath.Join(runDir, outContentDir),
		filepath.Join(runDir, outScanDir),
		filepath.Join(runDir, outLogsDir),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", fmt.Errorf("output: create %s: %w", d, err)
		}
		if err := os.WriteFile(filepath.Join(d, ".keep"), nil, 0o600); err != nil {
			return "", fmt.Errorf("output: create %s: %w", filepath.Join(d, ".keep"), err)
		}
	}

	var (
		hosts, ips, services, urls, endpoints, httpURLs, dnsLines []string
		findings                                                  []store.FindingRow
		evidenceRows                                              [][2]string
		entityCounts                                              = map[string]int{}
	)
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT type, key FROM entity ORDER BY type, key`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var typ, key string
			if err := rows.Scan(&typ, &key); err != nil {
				rows.Close()
				return err
			}
			entityCounts[typ]++
			switch graph.EntityType(typ) {
			case graph.TypeHost:
				hosts = append(hosts, key)
			case graph.TypeIP:
				ips = append(ips, key)
			case graph.TypeService:
				services = append(services, key)
			case graph.TypeURL:
				urls = append(urls, key)
			case graph.TypeEndpoint:
				endpoints = append(endpoints, key)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := queryLines(ctx, tx, `SELECT DISTINCT e.key
			FROM entity_fact f JOIN entity e ON e.id = f.entity_id
			WHERE e.type = 'url' AND f.key = 'status' ORDER BY e.key`, &httpURLs); err != nil {
			return err
		}
		if err := queryLines(ctx, tx, `SELECT e.type || ' ' || e.key || ' ' || f.key || '=' || f.value
			FROM entity_fact f JOIN entity e ON e.id = f.entity_id
			WHERE e.type IN ('domain', 'host')
			  AND f.key IN ('ns', 'mx', 'txt', 'spf', 'dmarc_policy', 'dmarc_subpolicy', 'saas')
			ORDER BY e.key, f.key, f.value`, &dnsLines); err != nil {
			return err
		}
		evRows, err := tx.QueryContext(ctx, `
			SELECT e.key, f.value
			FROM entity_fact f JOIN entity e ON e.id = f.entity_id
			WHERE f.key IN ('evidence', 'reproduction')
			ORDER BY e.key, f.key, f.value`)
		if err != nil {
			return err
		}
		for evRows.Next() {
			var asset, value string
			if err := evRows.Scan(&asset, &value); err != nil {
				evRows.Close()
				return err
			}
			evidenceRows = append(evidenceRows, [2]string{asset, value})
		}
		if err := evRows.Close(); err != nil {
			return err
		}
		if err := evRows.Err(); err != nil {
			return err
		}
		findings, err = store.ListFindings(ctx, tx)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("output: read graph: %w", err)
	}

	sort.Strings(hosts)
	sort.Strings(ips)
	sort.Strings(services)
	sort.Strings(urls)
	sort.Strings(endpoints)
	sort.Strings(httpURLs)
	roots := seedRoots(meta.Seeds)
	writeLines := func(dir, name string, lines []string) error {
		data := []byte{}
		if len(lines) > 0 {
			data = []byte(strings.Join(lines, "\n") + "\n")
		}
		return os.WriteFile(filepath.Join(dir, name), data, 0o600)
	}
	files := []struct {
		dir, name string
		lines     []string
	}{
		{outRootsDir, "roots.txt", roots},
		{outSubsDir, "subdomains.txt", hosts},
		{outResolveDir, "resolved.txt", hosts},
		{outResolveDir, "ips.txt", ips},
		{outResolveDir, "dns.txt", dnsLines},
		{outPortsDir, "open.txt", services},
		{outHTTPDir, "http.txt", httpURLs},
		{outContentDir, "urls.txt", urls},
		{outContentDir, "endpoints.txt", endpoints},
	}
	for _, f := range files {
		if err := writeLines(filepath.Join(runDir, f.dir), f.name, f.lines); err != nil {
			return "", fmt.Errorf("output: write %s/%s: %w", f.dir, f.name, err)
		}
	}

	evidenceByAsset := map[string][]string{}
	for _, er := range evidenceRows {
		evidenceByAsset[er[0]] = append(evidenceByAsset[er[0]], er[1])
	}
	findingDocs := make([]findingDoc, 0, len(findings))
	for _, row := range findings {
		pf := prioritize.ParseFinding(row.Value)
		doc := findingDoc{
			Asset: row.Identifier, Kind: row.Kind, Severity: pf.Severity, Template: pf.Template,
			CVE: pf.CVE, Value: row.Value, Source: row.Source, Criticality: row.Criticality,
		}
		prefix := row.Value + " | "
		for _, ev := range evidenceByAsset[row.Identifier] {
			if !strings.HasPrefix(ev, prefix) {
				continue
			}
			text := strings.TrimPrefix(ev, prefix)
			if strings.HasPrefix(strings.ToLower(text), "curl ") {
				if doc.Reproduction == "" {
					doc.Reproduction = text
				}
			} else {
				doc.Evidence = append(doc.Evidence, text)
			}
		}
		if doc.Reproduction == "" && strings.HasPrefix(strings.ToLower(row.Identifier), "http") {
			doc.Reproduction = "curl -sSk '" + strings.ReplaceAll(row.Identifier, "'", `'"'"'`) + "'"
		}
		findingDocs = append(findingDocs, doc)
	}
	fb, err := json.MarshalIndent(findingDocs, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(runDir, outScanDir, "findings.json"), append(fb, '\n'), 0o600); err != nil {
		return "", fmt.Errorf("output: write findings.json: %w", err)
	}
	coverage := coverageDoc{
		SchemaVersion:      1,
		SourcesRun:         meta.Stats.SourceRuns,
		SkippedUnavailable: meta.Stats.SkippedUnavailable,
		SkippedMode:        meta.Stats.SkippedMode,
		SkippedScope:       meta.Stats.SkippedScope,
		SkippedDepth:       meta.Stats.SkippedDepth,
		SkippedFanout:      meta.Stats.SkippedFanout,
		BudgetLimit:        meta.BudgetLimit,
		BudgetUsed:         meta.Stats.BudgetUsed,
		BudgetCut:          meta.Stats.BudgetCut,
		Failed:             meta.Stats.Errors,
	}
	if coverage.SourcesRun == nil {
		coverage.SourcesRun = map[string]int{}
	}
	covJSON, err := json.MarshalIndent(coverage, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(runDir, outScanDir, "coverage.json"), append(covJSON, '\n'), 0o600); err != nil {
		return "", fmt.Errorf("output: write coverage.json: %w", err)
	}

	dur := int64(meta.Ended.Sub(meta.Started).Seconds())
	if dur < 0 {
		dur = 0
	}
	stages := []stageRecord{
		{Name: "roots", Status: "succeeded", DurationSeconds: dur, Inputs: len(meta.Seeds), Outputs: len(roots), Note: "materialised from the entity graph"},
		{Name: "subs", Status: "succeeded", DurationSeconds: dur, Inputs: len(roots), Outputs: len(hosts), Note: "materialised from the entity graph"},
		{Name: "resolve", Status: "succeeded", DurationSeconds: dur, Inputs: len(hosts), Outputs: len(ips), Note: "materialised from the entity graph"},
		{Name: "ports", Status: "succeeded", DurationSeconds: dur, Inputs: len(ips), Outputs: len(services), Note: "materialised from the entity graph"},
		{Name: "http", Status: "succeeded", DurationSeconds: dur, Inputs: len(hosts) + len(services), Outputs: len(httpURLs), Note: "materialised from the entity graph"},
		{Name: "content", Status: "succeeded", DurationSeconds: dur, Inputs: len(httpURLs), Outputs: len(urls), Note: "materialised from the entity graph"},
		{Name: "scan", Status: "succeeded", DurationSeconds: dur, Inputs: len(urls), Outputs: len(findingDocs), Note: "materialised from the entity graph"},
	}
	stagesJSON, err := json.MarshalIndent(stagesDoc{SchemaVersion: 1, RunID: runID, Stages: stages, TotalDurationSeconds: dur}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(runDir, "stages.json"), append(stagesJSON, '\n'), 0o600); err != nil {
		return "", fmt.Errorf("output: write stages.json: %w", err)
	}
	manifest := runManifest{
		RunID: runID, Target: meta.Target, Label: meta.Label, Stamp: meta.Stamp,
		StartedAt: util.ISOStamp(meta.Started), EndedAt: util.ISOStamp(meta.Ended),
		Mode: meta.Mode, Org: meta.Org, ScopeAllowlist: meta.Scope,
		Stats: map[string]int{
			"jobs": meta.Stats.Jobs, "collects": meta.Stats.Collects, "cache_hits": meta.Stats.CacheHits,
			"produced": meta.Stats.Produced, "budget_used": meta.Stats.BudgetUsed, "budget_limit": meta.BudgetLimit,
			"budget_cut": meta.Stats.BudgetCut, "skipped_unavailable": meta.Stats.SkippedUnavailable,
			"skipped_mode": meta.Stats.SkippedMode, "skipped_scope": meta.Stats.SkippedScope,
			"skipped_depth": meta.Stats.SkippedDepth, "skipped_fanout": meta.Stats.SkippedFanout,
			"errors": meta.Stats.Errors,
		},
		EntityCounts: entityCounts,
	}
	runJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(runDir, "run.json"), append(runJSON, '\n'), 0o600); err != nil {
		return "", fmt.Errorf("output: write run.json: %w", err)
	}
	return runDir, nil
}

func queryLines(ctx context.Context, tx *sql.Tx, query string, dst *[]string) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		*dst = append(*dst, s)
	}
	return rows.Err()
}

// seedRoots returns the distinct domain/host roots named by the seeds.
func seedRoots(seeds []graph.Seed) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range seeds {
		if s.Type != graph.TypeDomain {
			continue
		}
		if !seen[s.Key] {
			seen[s.Key] = true
			out = append(out, s.Key)
		}
	}
	if len(out) == 0 {
		for _, s := range seeds {
			if !seen[s.Key] {
				seen[s.Key] = true
				out = append(out, s.Key)
			}
		}
	}
	sort.Strings(out)
	return out
}

// sanitiseLabel makes a target safe to use as a directory name.
func sanitiseLabel(target string) string {
	s := strings.TrimSpace(target)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "run"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}
