package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TriageRow is one stored triage record.
type TriageRow struct {
	Fingerprint string
	Status      string
	Assignee    string
	Notes       string
	DueDate     *time.Time
	Suppressed  bool
	UpdatedAt   time.Time
}

// TriagePatch carries optional triage updates; nil fields stay unchanged.
type TriagePatch struct {
	Status     *string
	Assignee   *string
	Notes      *string
	DueDate    *string // YYYY-MM-DD, or empty string to clear
	Suppressed *bool
}

// ValidStatus reports whether s is an allowed triage status.
func ValidStatus(s string) bool {
	switch s {
	case StatusOpen, StatusConfirmed, StatusFalsePos, StatusAcceptedRisk, StatusFixed, StatusRegressed:
		return true
	}
	return false
}

// ApplyTriage applies a patch to the finding identified by fingerprint or unique
// prefix, creating the triage row when absent.
func ApplyTriage(ctx context.Context, tx *sql.Tx, ref string, patch TriagePatch) (Finding, error) {
	all, err := List(ctx, tx)
	if err != nil {
		return Finding{}, err
	}
	ref = strings.TrimSpace(ref)
	var matches []Finding
	for _, f := range all {
		if f.Fingerprint == ref || strings.HasPrefix(f.Fingerprint, ref) {
			matches = append(matches, f)
		}
	}
	if len(matches) == 0 {
		return Finding{}, fmt.Errorf("finding %q not found", ref)
	}
	if len(matches) > 1 {
		return Finding{}, fmt.Errorf("finding reference %q is ambiguous (%d matches)", ref, len(matches))
	}
	f := matches[0]
	status := f.Status
	assignee := f.Assignee
	notes := f.Notes
	suppressed := f.Suppressed
	due := f.DueDate
	if patch.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*patch.Status))
		if !ValidStatus(s) {
			return Finding{}, fmt.Errorf("invalid status %q (expected open, confirmed, false-positive, accepted-risk, fixed or regressed)", *patch.Status)
		}
		status = s
	}
	if patch.Assignee != nil {
		assignee = strings.TrimSpace(*patch.Assignee)
	}
	if patch.Notes != nil {
		notes = strings.TrimSpace(*patch.Notes)
	}
	if patch.Suppressed != nil {
		suppressed = *patch.Suppressed
	}
	if patch.DueDate != nil {
		raw := strings.TrimSpace(*patch.DueDate)
		if raw == "" {
			due = nil
		} else {
			t, err := time.Parse("2006-01-02", raw)
			if err != nil {
				return Finding{}, fmt.Errorf("invalid due date %q (expected YYYY-MM-DD)", raw)
			}
			due = &t
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_triage (org_id, fingerprint, status, assignee, notes, due_date, suppressed, updated_at)
		VALUES (current_org_id(), $1, $2, $3, $4, $5, $6, now())
		ON CONFLICT (org_id, fingerprint) DO UPDATE SET
			status = EXCLUDED.status,
			assignee = EXCLUDED.assignee,
			notes = EXCLUDED.notes,
			due_date = EXCLUDED.due_date,
			suppressed = EXCLUDED.suppressed,
			updated_at = now()`,
		f.Fingerprint, status, assignee, notes, due, suppressed); err != nil {
		return Finding{}, fmt.Errorf("findings: triage: %w", err)
	}
	return Get(ctx, tx, f.Fingerprint)
}

// SetStatus is a convenience used by verification lifecycle updates. It never
// overwrites an operator's false-positive or accepted-risk decision.
func SetStatus(ctx context.Context, tx *sql.Tx, fingerprint, status string) error {
	if !ValidStatus(status) {
		return fmt.Errorf("invalid status %q", status)
	}
	var current string
	err := tx.QueryRowContext(ctx, `SELECT status FROM finding_triage WHERE fingerprint = $1`, fingerprint).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Never override explicit operator triage decisions.
	if current == StatusFalsePos || current == StatusAcceptedRisk {
		return nil
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO finding_triage (org_id, fingerprint, status, updated_at)
		VALUES (current_org_id(), $1, $2, now())
		ON CONFLICT (org_id, fingerprint) DO UPDATE SET status = EXCLUDED.status, updated_at = now()`,
		fingerprint, status)
	return err
}
