package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/config"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

// runReport renders the entity graph and the ranked findings a scan produced, as
// Markdown, JSON or SARIF, read from the database. It contacts nothing: a report
// cannot widen what was scanned.
func runReport(ctx context.Context, args []string) error {
	fs := flagSet("report")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	format := fs.String("format", "md", "md (Markdown), json, or sarif")
	out := fs.String("out", "", "write to this file instead of standard output")
	if err := parseFlags(fs, "fal-x report [--format md|json|sarif] [--out file] [--org slug]", args); err != nil {
		return err
	}
	switch *format {
	case "md", "json", "sarif":
	default:
		return logging.Usagef("unknown format %q (expected md, json or sarif)", *format)
	}
	if fs.NArg() != 0 {
		return logging.Usagef("report takes no arguments, got %q", fs.Arg(0))
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	id, err := db.EnsureOrg(ctx, orgSlug(*org), orgSlug(*org))
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	rep, err := loadGraphReport(ctx, scoped, time.Now())
	if err != nil {
		return logging.Runtimef("%v", err)
	}

	var b []byte
	switch *format {
	case "json":
		if b, err = renderJSONReport(rep); err != nil {
			return logging.Runtimef("%v", err)
		}
	case "sarif":
		if b, err = renderSARIFReport(rep); err != nil {
			return logging.Runtimef("%v", err)
		}
	default:
		b = renderMarkdownReport(rep)
	}
	return writeOut(*out, b)
}

// jsonReport is the stable machine-readable report shape.
type jsonReport struct {
	Generated string         `json:"generated"`
	Counts    map[string]int `json:"counts"`
	Assets    []reportAsset  `json:"assets"`
	Findings  []rankedItem   `json:"findings"`
}

// newJSONReport builds the JSON view of a report with empty collections encoded as
// [] rather than null, so consumers can iterate without a nil check.
func newJSONReport(rep *graphReport) jsonReport {
	jr := jsonReport{
		Generated: rep.Generated.UTC().Format(time.RFC3339),
		Counts:    rep.Counts,
		Assets:    rep.Assets,
		Findings:  rep.Findings,
	}
	if jr.Counts == nil {
		jr.Counts = map[string]int{}
	}
	if jr.Assets == nil {
		jr.Assets = []reportAsset{}
	}
	if jr.Findings == nil {
		jr.Findings = []rankedItem{}
	}
	return jr
}

// renderJSONReport renders the snapshot as a JSON document: the counts, every asset
// with its facts and provenance, and each ranked finding with its derivation.
func renderJSONReport(rep *graphReport) ([]byte, error) {
	b, err := json.MarshalIndent(newJSONReport(rep), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// SARIF 2.1.0 shapes, covering the subset Fal-X emits.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

// sarifLevel maps Fal-X's urgency decision onto a SARIF result level.
func sarifLevel(decision string) string {
	switch decision {
	case "Act":
		return "error"
	case "Attend":
		return "warning"
	default:
		return "note"
	}
}

// sarifRuleID picks the stable rule identifier for a finding: the CVE when it names
// one, otherwise the template, and a constant fallback.
func sarifRuleID(it rankedItem) string {
	switch {
	case it.CVE != "":
		return it.CVE
	case it.Template != "":
		return it.Template
	default:
		return "falx-finding"
	}
}

// renderSARIFReport renders the ranked findings as a SARIF 2.1.0 log for code
// scanning and security tooling. Each result carries the asset as a logical
// location and the full score derivation in its properties.
func renderSARIFReport(rep *graphReport) ([]byte, error) {
	results := make([]sarifResult, 0, len(rep.Findings))
	rules := make([]sarifRule, 0, len(rep.Findings))
	seenRule := map[string]bool{}
	for _, it := range rep.Findings {
		ruleID := sarifRuleID(it)
		if !seenRule[ruleID] {
			seenRule[ruleID] = true
			desc := it.Template
			if desc == "" {
				desc = ruleID
			}
			rules = append(rules, sarifRule{
				ID:               ruleID,
				Name:             ruleID,
				ShortDescription: sarifMessage{Text: desc},
				Properties:       map[string]any{"tags": []string{"security"}},
			})
		}

		title := it.Template
		if title == "" {
			title = ruleID
		}
		props := map[string]any{
			"rank":     it.Rank,
			"score":    it.Score,
			"decision": it.Decision,
			"asset":    it.Asset,
			"kind":     it.Kind,
			"severity": it.Severity,
			"source":   it.Source,
			"why":      it.Why,
		}
		if it.CVE != "" {
			props["cve"] = it.CVE
		}
		results = append(results, sarifResult{
			RuleID: ruleID,
			Level:  sarifLevel(it.Decision),
			Message: sarifMessage{Text: fmt.Sprintf("%s on %s (score %d, %s)",
				title, it.Asset, it.Score, it.Decision)},
			Locations: []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{
					Name:               it.Asset,
					FullyQualifiedName: it.Asset,
					Kind:               "resource",
				}},
			}},
			Properties: props,
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "Fal-X",
				Version:        config.Version,
				InformationURI: "https://github.com/BhargavPalan/Fal-X",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
