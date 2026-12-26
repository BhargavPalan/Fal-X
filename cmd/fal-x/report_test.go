package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/prioritize"
)

var reportWhen = time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)

func float32Ptr(v float32) *float32 { return &v }

func sampleReport() *graphReport {
	counts := map[graph.EntityType]int{graph.TypeHost: 2, graph.TypeEmail: 1}
	inv := []graph.InvRow{
		{EntityType: "service", EntityKey: "b.example.test:443", FactKey: "server", FactValue: "nginx", Source: "native/http", Confidence: 0.8},
		{EntityType: "host", EntityKey: "b.example.test", FactKey: "server", FactValue: "nginx/1.25", Source: "native/http", Confidence: 0.9},
		{EntityType: "host", EntityKey: "a.example.test", FactKey: "", FactValue: "", Source: "", Confidence: 1},
		{EntityType: "host", EntityKey: "b.example.test", FactKey: "country", FactValue: "NL", Source: "asn", Confidence: 0.7},
		{EntityType: "email", EntityKey: "ops@example.test", FactKey: "role", FactValue: "role", Source: "people", Confidence: 1},
	}
	act := prioritize.Score(prioritize.Input{Severity: "critical", CVE: "CVE-2021-44228", KEV: true})
	attend := prioritize.Score(prioritize.Input{Severity: "medium", CVE: "CVE-2023-48795", EPSS: float32Ptr(0.9)})
	track := prioritize.Score(prioritize.Input{Severity: "low", Exposure: "phpinfo"})
	ranked := []prioritize.Ranked{
		{Asset: "a.example.test", Kind: "host", Source: "scanner",
			Finding: prioritize.Finding{Severity: "critical", Template: "CVE-2021-44228", CVE: "CVE-2021-44228"}, Result: act},
		{Asset: "b.example.test:443", Kind: "service", Source: "scanner",
			Finding: prioritize.Finding{Severity: "medium", Template: "CVE-2023-48795", CVE: "CVE-2023-48795"}, Result: attend},
		{Asset: "b.example.test", Kind: "host", Source: "scanner",
			Finding: prioritize.Finding{Severity: "low", Template: "phpinfo"}, Result: track},
		{Asset: "a.example.test", Kind: "host", Source: "scanner",
			Finding: prioritize.Finding{Severity: "critical", Template: "CVE-2021-44228", CVE: "CVE-2021-44228"}, Result: act},
	}
	return newGraphReport(counts, inv, ranked, reportWhen)
}

func TestNewGraphReportIsDeterministic(t *testing.T) {
	rep := sampleReport()
	if got := rep.Generated.Format(time.RFC3339); got != "2026-12-26T09:30:00Z" {
		t.Errorf("generated = %s", got)
	}
	if len(rep.Assets) != 4 {
		t.Fatalf("assets = %d, want 4 (entities without facts included)", len(rep.Assets))
	}
	// Sorted by type, then key.
	order := []string{"email/ops@example.test", "host/a.example.test", "host/b.example.test", "service/b.example.test:443"}
	for i, want := range order {
		if got := rep.Assets[i].Type + "/" + rep.Assets[i].Key; got != want {
			t.Errorf("asset[%d] = %s, want %s", i, got, want)
		}
	}
	// Facts on b.example.test are sorted by key: country before server.
	var bHost *reportAsset
	for i := range rep.Assets {
		if rep.Assets[i].Type == "host" && rep.Assets[i].Key == "b.example.test" {
			bHost = &rep.Assets[i]
		}
	}
	if bHost == nil || len(bHost.Facts) != 2 || bHost.Facts[0].Key != "country" || bHost.Facts[1].Key != "server" {
		t.Fatalf("facts not sorted: %+v", bHost)
	}
	if len(rep.Findings) != 4 || rep.Findings[0].Rank != 1 || rep.Findings[3].Rank != 4 {
		t.Errorf("findings not ranked: %+v", rep.Findings)
	}
	sum := 0
	for _, w := range rep.Findings[0].Why {
		sum += w.Points
	}
	if sum != rep.Findings[0].Score {
		t.Errorf("derivation sums to %d, score is %d", sum, rep.Findings[0].Score)
	}
}

func TestRenderMarkdownReport(t *testing.T) {
	md := string(renderMarkdownReport(sampleReport()))
	for _, want := range []string{
		"# Attack surface", "2026-12-26T09:30:00Z", "## Summary", "- host: 2",
		"## Hosts (2)", "## Services (1)", "## Emails (1)",
		"b.example.test - nginx/1.25", "## Findings",
		"| 1 |", "CVE-2021-44228", "b.example.test:443",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "## Certificates") {
		t.Error("empty entity sections should be omitted")
	}
}

func TestRenderMarkdownReportEscapesScannedText(t *testing.T) {
	rep := newGraphReport(nil, nil, nil, reportWhen)
	rep.Assets = []reportAsset{{Type: "host", Key: "[click](http://evil.example)|<b>x</b>", Facts: []reportFact{}}}
	rep.Findings = []rankedItem{{Rank: 1, Asset: "a|b", Severity: "low", Template: "`rm -rf`", Score: 5, Decision: "Track"}}
	md := string(renderMarkdownReport(rep))
	for _, bad := range []string{"[click](http://evil.example)", "<b>", "`rm -rf`", "| a|b |"} {
		if strings.Contains(md, bad) {
			t.Errorf("hostile text survived as markup: %q in\n%s", bad, md)
		}
	}
}

func TestRenderJSONReportShape(t *testing.T) {
	b, err := renderJSONReport(sampleReport())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Generated string                   `json:"generated"`
		Counts    map[string]int           `json:"counts"`
		Assets    []reportAsset            `json:"assets"`
		Findings  []map[string]interface{} `json:"findings"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, b)
	}
	if got.Generated != "2026-12-26T09:30:00Z" || got.Counts["host"] != 2 {
		t.Errorf("header wrong: %+v", got)
	}
	if len(got.Assets) != 4 || len(got.Findings) != 4 {
		t.Fatalf("assets=%d findings=%d", len(got.Assets), len(got.Findings))
	}
	if _, ok := got.Findings[0]["why"].([]interface{}); !ok {
		t.Errorf("finding is missing its derivation: %+v", got.Findings[0])
	}
	if got.Findings[0]["decision"] != "Act" || got.Findings[0]["asset"] != "a.example.test" {
		t.Errorf("finding fields wrong: %+v", got.Findings[0])
	}

	// An empty report encodes empty arrays rather than nulls.
	empty, err := renderJSONReport(newGraphReport(nil, nil, nil, reportWhen))
	if err != nil {
		t.Fatal(err)
	}
	for _, nilField := range []string{`"assets": null`, `"findings": null`, `"counts": null`} {
		if strings.Contains(string(empty), nilField) {
			t.Errorf("empty JSON report has %s:\n%s", nilField, empty)
		}
	}
}

func TestRenderSARIFReportShape(t *testing.T) {
	b, err := renderSARIFReport(sampleReport())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					LogicalLocations []struct {
						FullyQualifiedName string `json:"fullyQualifiedName"`
						Kind               string `json:"kind"`
					} `json:"logicalLocations"`
				} `json:"locations"`
				Properties map[string]interface{} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, b)
	}
	if got.Version != "2.1.0" || got.Schema == "" || len(got.Runs) != 1 {
		t.Fatalf("envelope wrong: %+v", got)
	}
	run := got.Runs[0]
	if run.Tool.Driver.Name != "Fal-X" {
		t.Errorf("driver name = %q", run.Tool.Driver.Name)
	}
	// Four results, but the repeated CVE rule is declared once.
	if len(run.Results) != 4 {
		t.Fatalf("results = %d, want 4", len(run.Results))
	}
	if len(run.Tool.Driver.Rules) != 3 {
		t.Errorf("rules = %d, want 3 deduplicated", len(run.Tool.Driver.Rules))
	}
	// Act -> error, Attend -> warning, Track -> note.
	for i, want := range []string{"error", "warning", "note", "error"} {
		if run.Results[i].Level != want {
			t.Errorf("result[%d] level = %q, want %q", i, run.Results[i].Level, want)
		}
	}
	if run.Results[0].RuleID != "CVE-2021-44228" || run.Results[2].RuleID != "phpinfo" {
		t.Errorf("rule ids wrong: %q, %q", run.Results[0].RuleID, run.Results[2].RuleID)
	}
	if run.Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName != "a.example.test" ||
		run.Results[0].Locations[0].LogicalLocations[0].Kind != "resource" {
		t.Errorf("logical location wrong: %+v", run.Results[0].Locations)
	}
	if !strings.Contains(run.Results[0].Message.Text, "a.example.test") ||
		!strings.Contains(run.Results[0].Message.Text, "Act") {
		t.Errorf("message missing asset or decision: %q", run.Results[0].Message.Text)
	}
	if why, ok := run.Results[0].Properties["why"].([]interface{}); !ok || len(why) == 0 {
		t.Errorf("SARIF result lost its derivation: %+v", run.Results[0].Properties)
	}

	// Empty findings still produce a valid log with empty arrays, not nulls.
	empty, err := renderSARIFReport(newGraphReport(nil, nil, nil, reportWhen))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"rules": null`, `"results": null`} {
		if strings.Contains(string(empty), bad) {
			t.Errorf("empty SARIF log has %s:\n%s", bad, empty)
		}
	}
}

func TestReportCommandValidation(t *testing.T) {
	t.Setenv("FALX_DSN", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PGDSN", "")

	err := runSubcommand(t, "report", []string{"--format", "pdf"})
	if exitCode(err) != logging.StatusUsage || !strings.Contains(err.Error(), "unknown format") {
		t.Errorf("unknown format: %v", err)
	}
	err = runSubcommand(t, "report", []string{"extra"})
	if exitCode(err) != logging.StatusUsage {
		t.Errorf("unexpected argument: %v", err)
	}
	for _, f := range []string{"md", "json", "sarif"} {
		err := runSubcommand(t, "report", []string{"--format", f})
		if exitCode(err) != logging.StatusUsage || !strings.Contains(err.Error(), "FALX_DSN") {
			t.Errorf("--format %s without a DSN: %v", f, err)
		}
	}
	if err := runSubcommand(t, "report", []string{"--help"}); !errors.Is(err, errHelp) {
		t.Errorf("--help returned %v", err)
	}
}
