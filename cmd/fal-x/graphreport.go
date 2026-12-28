package main

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/prioritize"
	"github.com/BhargavPalan/Fal-X/internal/store"
	"github.com/BhargavPalan/Fal-X/internal/util"
)

// reportFact is one observed fact on an entity in the report model.
type reportFact struct {
	Key        string  `json:"key"`
	Value      string  `json:"value"`
	Source     string  `json:"source,omitempty"`
	Confidence float64 `json:"confidence"`
}

// reportAsset is one entity with its facts, deterministic and ready to render.
type reportAsset struct {
	Type  string       `json:"type"`
	Key   string       `json:"key"`
	Facts []reportFact `json:"facts"`
}

// graphReport is the snapshot every report format renders from: the entity counts,
// the inventory and the ranked findings, taken in one tenant transaction.
type graphReport struct {
	Generated time.Time
	Counts    map[string]int
	Assets    []reportAsset
	Findings  []rankedItem
	// Detailed holds the normalized finding model for the extended API and
	// exports; Chains holds correlated attack chains derived from it.
	Detailed []findings.Finding
	Chains   []findings.Chain
	Trends   []findings.Snapshot
}

// loadGraphReport reads the entity graph and ranked findings as one snapshot.
// It contacts nothing: a report cannot widen what was scanned.
func loadGraphReport(ctx context.Context, db *store.DB, now time.Time) (*graphReport, error) {
	var rep *graphReport
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		counts, err := graph.CountByType(ctx, tx)
		if err != nil {
			return err
		}
		inv, err := graph.Inventory(ctx, tx)
		if err != nil {
			return err
		}
		ranked, err := prioritize.RankAll(ctx, tx)
		if err != nil {
			return err
		}
		detailed, err := findings.List(ctx, tx)
		if err != nil {
			return err
		}
		trends, err := findings.ListSnapshots(ctx, tx, 200)
		if err != nil {
			return err
		}
		rep = newGraphReport(counts, inv, ranked, now)
		rep.Detailed = detailed
		rep.Chains = findings.BuildChains(detailed)
		rep.Trends = trends
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rep, nil
}

// newGraphReport builds the deterministic report model from the raw query results.
func newGraphReport(counts map[graph.EntityType]int, inv []graph.InvRow, ranked []prioritize.Ranked, generated time.Time) *graphReport {
	rep := &graphReport{
		Generated: generated.UTC(),
		Counts:    make(map[string]int, len(counts)),
		Assets:    make([]reportAsset, 0),
		Findings:  buildRankedItems(ranked),
	}
	for t, c := range counts {
		rep.Counts[string(t)] = c
	}

	index := map[entKey]int{}
	for _, row := range inv {
		k := entKey{row.EntityType, row.EntityKey}
		i, ok := index[k]
		if !ok {
			i = len(rep.Assets)
			index[k] = i
			rep.Assets = append(rep.Assets, reportAsset{Type: row.EntityType, Key: row.EntityKey, Facts: []reportFact{}})
		}
		if row.FactKey != "" {
			rep.Assets[i].Facts = append(rep.Assets[i].Facts, reportFact{
				Key: row.FactKey, Value: row.FactValue, Source: row.Source, Confidence: row.Confidence,
			})
		}
	}
	sort.Slice(rep.Assets, func(i, j int) bool {
		if rep.Assets[i].Type != rep.Assets[j].Type {
			return rep.Assets[i].Type < rep.Assets[j].Type
		}
		return rep.Assets[i].Key < rep.Assets[j].Key
	})
	for i := range rep.Assets {
		sort.SliceStable(rep.Assets[i].Facts, func(a, b int) bool {
			fa, fb := rep.Assets[i].Facts[a], rep.Assets[i].Facts[b]
			if fa.Key != fb.Key {
				return fa.Key < fb.Key
			}
			if fa.Value != fb.Value {
				return fa.Value < fb.Value
			}
			return fa.Source < fb.Source
		})
	}
	return rep
}

// renderMarkdownReport renders the snapshot as the shareable Markdown document.
func renderMarkdownReport(rep *graphReport) []byte {
	var b strings.Builder
	b.WriteString("# Attack surface\n\n")
	fmt.Fprintf(&b, "_generated %s_\n\n", rep.Generated.UTC().Format(time.RFC3339))

	writeGraphSummary(&b, rep.Counts)
	byType := map[string][]reportAsset{}
	for _, a := range rep.Assets {
		byType[a.Type] = append(byType[a.Type], a)
	}
	writeEntityList(&b, "Hosts", byType["host"], []string{"server"})
	writeEntityList(&b, "Services", byType["service"], nil)
	writeEntityList(&b, "Certificates", byType["certificate"], []string{"subject_cn", "issuer", "not_after"})
	writeEntityList(&b, "Emails", byType["email"], nil)
	writeFindings(&b, rep.Findings)
	return []byte(b.String())
}

// entKey identifies one entity across the flat inventory rows.
type entKey struct{ typ, key string }

func writeGraphSummary(b *strings.Builder, counts map[string]int) {
	b.WriteString("## Summary\n\n")
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		fmt.Fprintf(b, "- %s: %d\n", util.MarkdownText(t), counts[t])
	}
	b.WriteString("\n")
}

// writeEntityList writes one section listing entities of a type, with selected facts
// appended for context.
func writeEntityList(b *strings.Builder, title string, assets []reportAsset, show []string) {
	if len(assets) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s (%d)\n\n", title, len(assets))
	for _, a := range assets {
		line := util.MarkdownText(a.Key)
		var extra []string
		for _, fk := range show {
			for _, f := range a.Facts {
				if f.Key == fk && f.Value != "" {
					extra = append(extra, util.MarkdownText(f.Value))
					break
				}
			}
		}
		if len(extra) > 0 {
			line += " - " + strings.Join(extra, ", ")
		}
		fmt.Fprintf(b, "- %s\n", line)
	}
	b.WriteString("\n")
}

// writeFindings writes the ranked CVE findings, most urgent first.
func writeFindings(b *strings.Builder, ranked []rankedItem) {
	b.WriteString("## Findings\n\n")
	if len(ranked) == 0 {
		b.WriteString("No matched vulnerabilities. Run `fal-x intel sync` and `fal-x match` if this is unexpected.\n\n")
		return
	}
	b.WriteString("| # | Score | Decision | Asset | Severity | Finding |\n")
	b.WriteString("|---|------:|----------|-------|----------|---------|\n")
	for _, r := range ranked {
		fmt.Fprintf(b, "| %d | %d | %s | %s | %s | %s |\n",
			r.Rank, r.Score, util.MarkdownText(r.Decision), util.MarkdownText(r.Asset),
			util.MarkdownText(r.Severity), util.MarkdownText(r.Template))
	}
	b.WriteString("\n")
}
