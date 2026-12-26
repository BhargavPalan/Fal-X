package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/engine"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestWriteRunOutputCreatesEstablishedLayout(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	orgID, err := db.EnsureOrg(ctx, "outputtest", "outputtest")
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := db.WithOrg(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		host, err := graph.Resolve(ctx, tx, orgID, graph.TypeHost, "api.example.com", "api.example.com", 1)
		if err != nil {
			return err
		}
		u, err := graph.Resolve(ctx, tx, orgID, graph.TypeURL, "https://api.example.com/", "https://api.example.com/", 1)
		if err != nil {
			return err
		}
		ip, err := graph.Resolve(ctx, tx, orgID, graph.TypeIP, "192.0.2.10", "192.0.2.10", 1)
		if err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, u, "status", "200", "test", false, 1, 0); err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, ip, "finding", "low demo-finding", "test", false, 1, 0); err != nil {
			return err
		}
		return graph.AddFact(ctx, tx, host, "ns", "ns1.example.com", "test", false, 1, 0)
	}); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	start := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dir, err := writeRunOutput(ctx, scoped, runOutputMeta{
		OutputRoot: root, Target: "https://api.example.com/", Started: start, Ended: start.Add(5 * time.Second),
		Mode: "active", Org: "outputtest", Scope: "example.com",
		Seeds: []graph.Seed{{Type: graph.TypeDomain, Key: "example.com"}},
		Stats: engine.Stats{Jobs: 3, Collects: 4, Produced: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantDir := filepath.Join(root, "api.example.com", "20261226-120000")
	if dir != wantDir {
		t.Fatalf("run dir = %q, want %q", dir, wantDir)
	}
	for _, d := range []string{"1-roots", "2-subs", "3-resolve", "4-ports", "5-http", "6-content", "7-scan", "logs"} {
		if st, err := os.Stat(filepath.Join(dir, d)); err != nil || !st.IsDir() {
			t.Errorf("missing stage directory %s", d)
		}
	}
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}
	if got := read("1-roots/roots.txt"); strings.TrimSpace(got) != "example.com" {
		t.Errorf("roots.txt = %q", got)
	}
	if got := read("2-subs/subdomains.txt"); strings.TrimSpace(got) != "api.example.com" {
		t.Errorf("subdomains.txt = %q", got)
	}
	if got := read("3-resolve/ips.txt"); strings.TrimSpace(got) != "192.0.2.10" {
		t.Errorf("ips.txt = %q", got)
	}
	if got := read("5-http/http.txt"); strings.TrimSpace(got) != "https://api.example.com/" {
		t.Errorf("http.txt = %q", got)
	}
	// A stage with no output must still have an empty file, not a missing one.
	if st, err := os.Stat(filepath.Join(dir, "4-ports", "open.txt")); err != nil || st.Size() != 0 {
		t.Errorf("open.txt should exist and be empty: err=%v", err)
	}
	var findings []findingDoc
	if err := json.Unmarshal([]byte(read("7-scan/findings.json")), &findings); err != nil {
		t.Fatalf("findings.json: %v", err)
	}
	if len(findings) != 1 || findings[0].Asset != "192.0.2.10" || findings[0].Severity != "low" {
		t.Errorf("findings = %+v", findings)
	}
	var stages stagesDoc
	if err := json.Unmarshal([]byte(read("stages.json")), &stages); err != nil {
		t.Fatalf("stages.json: %v", err)
	}
	if stages.SchemaVersion != 1 || len(stages.Stages) != 7 {
		t.Errorf("stages doc = %+v", stages)
	}
	var manifest runManifest
	if err := json.Unmarshal([]byte(read("run.json")), &manifest); err != nil {
		t.Fatalf("run.json: %v", err)
	}
	if manifest.Target != "https://api.example.com/" || manifest.Org != "outputtest" ||
		manifest.Stats["jobs"] != 3 || manifest.EntityCounts["host"] != 1 {
		t.Errorf("manifest = %+v", manifest)
	}
	// A second run in the same second must not overwrite the first.
	dir2, err := writeRunOutput(ctx, scoped, runOutputMeta{
		OutputRoot: root, Target: "https://api.example.com/", Started: start, Ended: start.Add(time.Second),
		Mode: "active", Org: "outputtest", Seeds: []graph.Seed{{Type: graph.TypeDomain, Key: "example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dir2 == dir {
		t.Errorf("second run reused directory %s", dir)
	}
}

func TestWriteRunOutputIncludesEvidenceCoverageAndReproduction(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	slug := "output-evidence-" + time.Now().Format("150405.000000")
	orgID, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := db.WithOrg(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		u, err := graph.Resolve(ctx, tx, orgID, graph.TypeURL, "https://api.example.com/search?q=1", "https://api.example.com/search?q=1", 1)
		if err != nil {
			return err
		}
		for _, kv := range [][2]string{
			{"finding", "high reflected-xss q"},
			{"exposure", "reflected_xss"},
			{"evidence", "high reflected-xss q | payload reflected unescaped"},
			{"reproduction", "high reflected-xss q | curl -sSk 'https://api.example.com/search?q=PAYLOAD'"},
		} {
			if err := graph.AddFact(ctx, tx, u, kv[0], kv[1], "native/webvuln", false, 0.9, 0); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	start := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	dir, err := writeRunOutput(ctx, scoped, runOutputMeta{
		OutputRoot: root, Target: "https://api.example.com/", Started: start, Ended: start.Add(time.Second),
		Mode: "full", Org: slug, Scope: "api.example.com",
		Stats: engine.Stats{
			Jobs: 2, Collects: 3, BudgetUsed: 7, BudgetCut: 1, SkippedUnavailable: 4, SkippedMode: 5, Errors: 1,
			SourceRuns: map[string]int{"native/webvuln": 2},
		},
		BudgetLimit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "7-scan", "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var findings []findingDoc
	if err := json.Unmarshal(b, &findings); err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].Evidence) != 1 || findings[0].Reproduction == "" {
		t.Errorf("evidence/reproduction missing: %+v", findings)
	}
	cb, err := os.ReadFile(filepath.Join(dir, "7-scan", "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cov coverageDoc
	if err := json.Unmarshal(cb, &cov); err != nil {
		t.Fatal(err)
	}
	if cov.SourcesRun["native/webvuln"] != 2 || cov.BudgetLimit != 100 || cov.BudgetUsed != 7 ||
		cov.BudgetCut != 1 || cov.SkippedUnavailable != 4 || cov.SkippedMode != 5 || cov.Failed != 1 {
		t.Errorf("coverage = %+v", cov)
	}
}

func TestSanitiseLabel(t *testing.T) {
	cases := map[string]string{
		"https://Example.COM/path": "Example.COM",
		"example.com":              "example.com",
		"a b/c":                    "a_b_c",
		"":                         "run",
	}
	for in, want := range cases {
		if got := sanitiseLabel(in); got != want {
			t.Errorf("sanitiseLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
