package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Stats summarises finding counts for dashboards and reports.
type Stats struct {
	Total        int            `json:"total"`
	Open         int            `json:"open"`
	Active       int            `json:"active"`
	Suppressed   int            `json:"suppressed"`
	Overdue      int            `json:"overdue"`
	DueSoon      int            `json:"due_soon"`
	ByStatus     map[string]int `json:"by_status"`
	BySeverity   map[string]int `json:"by_severity"`
	ByConfidence map[string]int `json:"by_confidence"`
	ByClass      map[string]int `json:"by_class"`
	BySource     map[string]int `json:"by_source"`
	Chains       int            `json:"chains"`
	ByChainSev   map[string]int `json:"chains_by_severity"`
}

// ComputeStats aggregates findings and chains into dashboard counts. Overdue
// and due-soon counts use due dates on active findings (not fixed, false
// positive, accepted risk or suppressed).
func ComputeStats(all []Finding, chains []Chain) Stats {
	s := Stats{
		Total: len(all), Chains: len(chains),
		ByStatus: map[string]int{}, BySeverity: map[string]int{},
		ByConfidence: map[string]int{}, ByClass: map[string]int{},
		BySource: map[string]int{}, ByChainSev: map[string]int{},
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	soon := today.AddDate(0, 0, 7)
	for _, f := range all {
		st := f.Status
		if st == "" {
			st = StatusOpen
		}
		if st == StatusOpen {
			s.Open++
		}
		if f.Suppressed {
			s.Suppressed++
		}
		closed := f.Suppressed || st == StatusFixed || st == StatusFalsePos || st == StatusAcceptedRisk
		if !closed {
			s.Active++
			if f.DueDate != nil {
				due := f.DueDate.UTC().Truncate(24 * time.Hour)
				if due.Before(today) {
					s.Overdue++
				} else if !due.After(soon) {
					s.DueSoon++
				}
			}
		}
		s.ByStatus[st]++
		s.BySeverity[f.Severity]++
		s.ByConfidence[f.Confidence]++
		s.ByClass[f.Class]++
		s.BySource[f.Source]++
	}
	for _, c := range chains {
		s.ByChainSev[c.Severity]++
	}
	return s
}

// Snapshot is one historical stats point.
type Snapshot struct {
	CapturedAt time.Time `json:"captured_at"`
	Stats      Stats     `json:"stats"`
}

// SaveSnapshot records the current finding/chain stats as a trend point.
func SaveSnapshot(ctx context.Context, tx *sql.Tx, at time.Time, all []Finding, chains []Chain) error {
	stats := ComputeStats(all, chains)
	raw, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO finding_snapshot (org_id, captured_at, stats)
		VALUES (current_org_id(), $1, $2::jsonb)`, at.UTC(), string(raw))
	return err
}

// ListSnapshots returns historical snapshots newest first, limited to limit
// (0 defaults to 200).
func ListSnapshots(ctx context.Context, tx *sql.Tx, limit int) ([]Snapshot, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT captured_at, stats FROM finding_snapshot
		ORDER BY captured_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Snapshot
	for rows.Next() {
		var s Snapshot
		var raw []byte
		if err := rows.Scan(&s.CapturedAt, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &s.Stats) != nil {
			continue
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
