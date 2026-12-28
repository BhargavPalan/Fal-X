package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/monitor"
)

type gateBaselineEntry struct {
	Fingerprint string `json:"fingerprint,omitempty"`
	Class       string `json:"class,omitempty"`
	Asset       string `json:"asset,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Expires     string `json:"expires,omitempty"`
}

type gateBaseline struct {
	Version   int                 `json:"version"`
	Generated string              `json:"generated,omitempty"`
	Entries   []gateBaselineEntry `json:"entries"`
}

func matchesBaseline(entries []gateBaselineEntry, f findings.Finding, now time.Time) bool {
	for _, e := range entries {
		if strings.TrimSpace(e.Expires) != "" {
			t, err := time.Parse("2006-01-02", strings.TrimSpace(e.Expires))
			if err != nil || t.Before(now.UTC().Truncate(24*time.Hour)) {
				continue // expired baselines no longer suppress
			}
		}
		if e.Fingerprint != "" {
			if f.Fingerprint == e.Fingerprint || strings.HasPrefix(f.Fingerprint, e.Fingerprint) {
				return true
			}
			continue
		}
		if e.Class != "" && strings.EqualFold(e.Class, f.Class) {
			if e.Asset == "" || strings.Contains(strings.ToLower(f.Asset), strings.ToLower(e.Asset)) {
				return true
			}
		}
	}
	return false
}

func loadGateBaseline(path string, now time.Time) (gateBaseline, map[string]bool, error) {
	_ = now
	var b gateBaseline
	if strings.TrimSpace(path) == "" {
		return b, map[string]bool{}, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator supplied baseline path
	if err != nil {
		if os.IsNotExist(err) {
			return b, map[string]bool{}, nil
		}
		return b, map[string]bool{}, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, map[string]bool{}, fmt.Errorf("baseline %s: %w", path, err)
	}
	set := map[string]bool{}
	for _, e := range b.Entries {
		if e.Fingerprint != "" {
			set[e.Fingerprint] = true
		}
	}
	return b, set, nil
}

// runGate fails with a non-zero exit when active findings meet or exceed the
// configured severity thresholds and are not covered by an unexpired baseline.
func runGate(ctx context.Context, args []string) error {
	fs := flagSet("gate")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	failOn := fs.String("fail-on", "critical,high", "comma-separated severities that fail the gate")
	baselinePath := fs.String("baseline", "", "JSON baseline file of accepted findings")
	writeBaseline := fs.String("write-baseline", "", "write the current active findings to this baseline file")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := parseFlags(fs, "fal-x gate [--fail-on critical,high] [--baseline file] [--write-baseline file] [--json]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("gate takes no positional arguments")
	}
	thresholds := map[string]bool{}
	for _, s := range strings.Split(*failOn, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		switch s {
		case "critical", "high", "medium", "low", "info", "unknown":
			thresholds[s] = true
		default:
			return logging.Usagef("invalid --fail-on severity %q", s)
		}
	}
	if len(thresholds) == 0 {
		return logging.Usagef("--fail-on needs at least one severity")
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	now := time.Now().UTC()
	var all []findings.Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = findings.List(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	baseline, _, err := loadGateBaseline(*baselinePath, now)
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	var active, blocked []findings.Finding
	for _, f := range all {
		if f.Suppressed || f.Status == findings.StatusFixed || f.Status == findings.StatusFalsePos || f.Status == findings.StatusAcceptedRisk {
			continue
		}
		active = append(active, f)
	}
	// Include both entries from the file and baseline entries just written.
	entries := append([]gateBaselineEntry(nil), baseline.Entries...)
	for _, f := range active {
		if thresholds[strings.ToLower(f.Severity)] && !matchesBaseline(entries, f, now) {
			blocked = append(blocked, f)
		}
	}
	if *writeBaseline != "" {
		b := gateBaseline{Version: 1, Generated: now.Format(time.RFC3339), Entries: []gateBaselineEntry{}}
		for _, f := range active {
			b.Entries = append(b.Entries, gateBaselineEntry{Fingerprint: f.Fingerprint, Class: f.Class, Asset: f.Asset})
		}
		raw, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		if err := os.WriteFile(*writeBaseline, append(raw, '\n'), 0o600); err != nil {
			return logging.Runtimef("write baseline: %v", err)
		}
		logging.Ok("wrote baseline %s (%d active findings)", *writeBaseline, len(b.Entries))
	}
	if *asJSON {
		out := struct {
			Passed  bool               `json:"passed"`
			FailOn  []string           `json:"fail_on"`
			Active  int                `json:"active"`
			Blocked []findings.Finding `json:"blocked"`
			Entries int                `json:"baseline_entries"`
		}{Passed: len(blocked) == 0, FailOn: strings.Split(*failOn, ","), Active: len(active), Blocked: blocked, Entries: len(entries)}
		if out.Blocked == nil {
			out.Blocked = []findings.Finding{}
		}
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		_, _ = os.Stdout.Write(append(raw, '\n'))
	} else if len(blocked) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SEVERITY\tCONFIDENCE\tASSET\tCLASS\tFINDING")
		for _, f := range blocked {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Confidence, f.Asset, f.Class, f.Template)
		}
		_ = w.Flush()
	}
	if len(blocked) > 0 {
		return logging.Runtimef("gate failed: %d active finding(s) at or above --fail-on %s", len(blocked), *failOn)
	}
	logging.Ok("gate passed: %d active finding(s), none blocking at --fail-on %s", len(active), *failOn)
	return nil
}

// filterBaselinedEvents drops monitor events that correspond to a finding
// covered by an unexpired baseline entry. Non-finding events are kept.
func filterBaselinedEvents(events []monitor.ChangeEvent, entries []gateBaselineEntry, now time.Time) []monitor.ChangeEvent {
	out := make([]monitor.ChangeEvent, 0, len(events))
	for _, e := range events {
		if !strings.HasPrefix(e.Detail, "finding=") {
			out = append(out, e)
			continue
		}
		value := strings.TrimPrefix(e.Detail, "finding=")
		class := findings.Classify(value).Class
		f := findings.Finding{
			Fingerprint: findings.Fingerprint(e.Key, value),
			Class:       class,
			Asset:       e.Key,
			Value:       value,
		}
		if matchesBaseline(entries, f, now) {
			continue
		}
		out = append(out, e)
	}
	return out
}
