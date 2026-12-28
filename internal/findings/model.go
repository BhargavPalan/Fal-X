// Package findings builds the normalized finding model used by triage, reports,
// chains and exports. Findings stay as entity facts in the graph; this package
// derives taxonomy, confidence, impact, remediation, evidence and triage state.
package findings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/prioritize"
)

// Lifecycle statuses.
const (
	StatusOpen         = "open"
	StatusConfirmed    = "confirmed"
	StatusFalsePos     = "false-positive"
	StatusAcceptedRisk = "accepted-risk"
	StatusFixed        = "fixed"
	StatusRegressed    = "regressed"
)

// Finding is a normalized vulnerability finding with taxonomy, impact,
// remediation, evidence and triage state.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	EntityID    int64  `json:"-"`
	Asset       string `json:"asset"`
	AssetKind   string `json:"asset_kind,omitempty"`
	Severity    string `json:"severity"`
	Template    string `json:"template"`
	Value       string `json:"value"`
	CVE         string `json:"cve,omitempty"`
	Source      string `json:"source,omitempty"`
	Criticality int    `json:"criticality,omitempty"`

	Class       string   `json:"class,omitempty"`
	CWE         []string `json:"cwe,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	Compliance  []string `json:"compliance,omitempty"`
	CVSS        float64  `json:"cvss_estimate,omitempty"`
	Confidence  string   `json:"confidence"`
	Impact      string   `json:"impact,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`

	Evidence     []string         `json:"evidence,omitempty"`
	Reproduction string           `json:"reproduction,omitempty"`
	Screenshots  []string         `json:"screenshots,omitempty"`
	RawEvidence  []EvidenceRecord `json:"raw_evidence,omitempty"`
	Verification []string         `json:"verification,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`

	Status          string     `json:"status"`
	Assignee        string     `json:"assignee,omitempty"`
	Notes           string     `json:"notes,omitempty"`
	DueDate         *time.Time `json:"due_date,omitempty"`
	Suppressed      bool       `json:"suppressed,omitempty"`
	TriageUpdatedAt *time.Time `json:"triage_updated_at,omitempty"`
}

// EvidenceRecord is the structured raw evidence stored alongside a finding.
type EvidenceRecord struct {
	Finding      string `json:"finding"`
	Exposure     string `json:"exposure,omitempty"`
	Evidence     string `json:"evidence,omitempty"`
	Reproduction string `json:"reproduction,omitempty"`
	RecordedAt   string `json:"recorded_at,omitempty"`
}

// Meta is the normalized taxonomy and remediation metadata for one finding class.
type Meta struct {
	Class       string
	CWE         []string
	OWASP       string
	Impact      string
	Remediation string
	References  []string
	CVSS        float64
}

// Fingerprint returns the stable key for one finding on one asset. The scanner
// value is included so distinct parameters/classes on the same asset stay
// distinct while rescans of the same finding keep the same fingerprint.
func Fingerprint(asset, value string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(asset)) + "\x00" + strings.TrimSpace(value)))
	return hex.EncodeToString(h[:])
}

// Filter narrows a finding listing.
type Filter struct {
	Status   string
	Severity string
	Class    string
	Asset    string
	Assignee string
	Source   string
	Query    string
	OpenOnly bool
}

// Match reports whether f satisfies the filter.
func (f Filter) Match(x Finding) bool {
	if f.Status != "" && !strings.EqualFold(x.Status, f.Status) {
		return false
	}
	if f.Severity != "" && !strings.EqualFold(x.Severity, f.Severity) {
		return false
	}
	if f.Class != "" && !strings.EqualFold(x.Class, f.Class) {
		return false
	}
	if f.Asset != "" && !strings.Contains(strings.ToLower(x.Asset), strings.ToLower(f.Asset)) {
		return false
	}
	if f.Assignee != "" && !strings.EqualFold(x.Assignee, f.Assignee) {
		return false
	}
	if f.Source != "" && !strings.Contains(strings.ToLower(x.Source), strings.ToLower(f.Source)) {
		return false
	}
	if f.OpenOnly && (x.Status == StatusFixed || x.Status == StatusFalsePos) {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		hay := strings.ToLower(strings.Join([]string{x.Asset, x.Value, x.Template, x.CVE, x.Source, x.Class, x.OWASP, x.Notes, x.Assignee}, " "))
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

// List loads every stored finding with evidence, verification and triage state.
func List(ctx context.Context, tx *sql.Tx) ([]Finding, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT e.id, e.type, e.key, e.criticality, f.value, f.source, f.first_seen_at, f.last_seen_at
		FROM entity_fact f JOIN entity e ON e.id = f.entity_id
		WHERE f.key = 'finding'
		ORDER BY e.key, f.value`)
	if err != nil {
		return nil, fmt.Errorf("findings: list: %w", err)
	}
	type rawFinding struct {
		id, entityID               int64
		kind, asset, value, source string
		criticality                int
		firstSeen, lastSeen        time.Time
	}
	var raw []rawFinding
	for rows.Next() {
		var r rawFinding
		if err := rows.Scan(&r.entityID, &r.kind, &r.asset, &r.criticality, &r.value, &r.source, &r.firstSeen, &r.lastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		raw = append(raw, r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return []Finding{}, nil
	}

	evidenceByAsset := map[string][]string{}
	reproByAsset := map[string][]string{}
	screenshotByAsset := map[string][]string{}
	rawByAsset := map[string][]EvidenceRecord{}
	verifyByAsset := map[string][]string{}
	metaByAsset := map[string][]string{}
	frows, err := tx.QueryContext(ctx, `
		SELECT e.key, f.key, f.value, f.last_seen_at
		FROM entity_fact f JOIN entity e ON e.id = f.entity_id
		WHERE f.key IN ('evidence', 'reproduction', 'evidence_json', 'verification', 'custom_meta', 'screenshot')
		ORDER BY e.key, f.key, f.value`)
	if err != nil {
		return nil, err
	}
	for frows.Next() {
		var asset, key, value string
		var seen time.Time
		if err := frows.Scan(&asset, &key, &value, &seen); err != nil {
			frows.Close()
			return nil, err
		}
		switch key {
		case "evidence":
			evidenceByAsset[asset] = append(evidenceByAsset[asset], value)
		case "reproduction":
			reproByAsset[asset] = append(reproByAsset[asset], value)
		case "evidence_json":
			var rec EvidenceRecord
			if json.Unmarshal([]byte(value), &rec) == nil {
				rawByAsset[asset] = append(rawByAsset[asset], rec)
			}
		case "verification":
			verifyByAsset[asset] = append(verifyByAsset[asset], value)
		case "custom_meta":
			metaByAsset[asset] = append(metaByAsset[asset], value)
		case "screenshot":
			screenshotByAsset[asset] = append(screenshotByAsset[asset], value)
		}
	}
	if err := frows.Close(); err != nil {
		return nil, err
	}
	if err := frows.Err(); err != nil {
		return nil, err
	}

	triage := map[string]TriageRow{}
	trows, err := tx.QueryContext(ctx, `
		SELECT fingerprint, status, assignee, notes, due_date, suppressed, updated_at
		FROM finding_triage`)
	if err != nil {
		return nil, err
	}
	for trows.Next() {
		var tr TriageRow
		var due sql.NullTime
		if err := trows.Scan(&tr.Fingerprint, &tr.Status, &tr.Assignee, &tr.Notes, &due, &tr.Suppressed, &tr.UpdatedAt); err != nil {
			trows.Close()
			return nil, err
		}
		if due.Valid {
			d := due.Time
			tr.DueDate = &d
		}
		triage[tr.Fingerprint] = tr
	}
	if err := trows.Close(); err != nil {
		return nil, err
	}
	if err := trows.Err(); err != nil {
		return nil, err
	}

	out := make([]Finding, 0, len(raw))
	for _, r := range raw {
		pf := prioritize.ParseFinding(r.value)
		meta := Classify(r.value)
		meta = applyCustomMeta(meta, r.value, metaByAsset[r.asset])
		fp := Fingerprint(r.asset, r.value)
		f := Finding{
			Fingerprint: fp,
			EntityID:    r.entityID,
			Asset:       r.asset,
			AssetKind:   r.kind,
			Severity:    pf.Severity,
			Template:    pf.Template,
			Value:       r.value,
			CVE:         pf.CVE,
			Source:      r.source,
			Criticality: r.criticality,
			Class:       meta.Class,
			CWE:         meta.CWE,
			OWASP:       meta.OWASP,
			Compliance:  complianceFor(meta.Class, meta.OWASP, meta.CWE),
			CVSS:        meta.CVSS,
			Impact:      meta.Impact,
			Remediation: meta.Remediation,
			References:  meta.References,
			FirstSeen:   r.firstSeen,
			LastSeen:    r.lastSeen,
			Status:      StatusOpen,
		}
		prefix := r.value + " | "
		for _, ev := range evidenceByAsset[r.asset] {
			if strings.HasPrefix(ev, prefix) {
				f.Evidence = append(f.Evidence, strings.TrimPrefix(ev, prefix))
			}
		}
		for _, rp := range reproByAsset[r.asset] {
			if strings.HasPrefix(rp, prefix) {
				f.Reproduction = strings.TrimPrefix(rp, prefix)
			}
		}
		for _, rec := range rawByAsset[r.asset] {
			if rec.Finding == r.value {
				f.RawEvidence = append(f.RawEvidence, rec)
			}
		}
		f.Verification = append(f.Verification, verifyByAsset[r.asset]...)
		if shots := screenshotByAsset[r.asset]; len(shots) > 0 {
			f.Screenshots = append([]string(nil), shots...)
		}
		if tr, ok := triage[fp]; ok {
			f.Status = tr.Status
			f.Assignee = tr.Assignee
			f.Notes = tr.Notes
			f.DueDate = tr.DueDate
			f.Suppressed = tr.Suppressed
			u := tr.UpdatedAt
			f.TriageUpdatedAt = &u
		}
		f.Confidence = confidenceFor(f, meta)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if severityRank(out[i].Severity) != severityRank(out[j].Severity) {
			return severityRank(out[i].Severity) > severityRank(out[j].Severity)
		}
		if out[i].Asset != out[j].Asset {
			return out[i].Asset < out[j].Asset
		}
		return out[i].Value < out[j].Value
	})
	return out, nil
}

// Get finds a finding by exact fingerprint or unique prefix.
func Get(ctx context.Context, tx *sql.Tx, ref string) (Finding, error) {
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
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return Finding{}, fmt.Errorf("finding %q not found", ref)
	}
	return Finding{}, fmt.Errorf("finding reference %q is ambiguous (%d matches)", ref, len(matches))
}

// FindByFingerprints returns findings matching any fingerprint in the set.
func FindByFingerprints(all []Finding, set map[string]bool) []Finding {
	var out []Finding
	for _, f := range all {
		if set[f.Fingerprint] {
			out = append(out, f)
		}
	}
	return out
}

// applyCustomMeta overlays taxonomy metadata from a custom check definition when
// a matching custom_meta fact is present.
func applyCustomMeta(meta Meta, findingValue string, facts []string) Meta {
	prefix := findingValue + " | "
	for _, raw := range facts {
		if !strings.HasPrefix(raw, prefix) {
			continue
		}
		var m struct {
			CWE         []string `json:"cwe"`
			OWASP       string   `json:"owasp"`
			Impact      string   `json:"impact"`
			Remediation string   `json:"remediation"`
			References  []string `json:"references"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(raw, prefix)), &m) != nil {
			continue
		}
		if m.CWE != nil {
			meta.CWE = m.CWE
			meta.References = referencesFor(referencesFor(m.References, nil), m.CWE)
		} else if len(m.References) > 0 {
			meta.References = referencesFor(m.References, meta.CWE)
		}
		if m.OWASP != "" {
			meta.OWASP = m.OWASP
		}
		if m.Impact != "" {
			meta.Impact = m.Impact
		}
		if m.Remediation != "" {
			meta.Remediation = m.Remediation
		}
		break
	}
	return meta
}

func confidenceFor(f Finding, meta Meta) string {
	for _, v := range f.Verification {
		if strings.HasPrefix(strings.ToLower(v), "confirmed") {
			return "confirmed"
		}
	}
	if strings.Contains(f.Template, "verified") {
		return "confirmed"
	}
	if len(f.Evidence) > 0 && (f.Source == "native/webvuln" || f.Source == "native/webspec" || f.Source == "native/bypass403") {
		return "confirmed"
	}
	if strings.HasPrefix(f.Source, "native/") {
		if strings.Contains(f.Class, "exposed") || strings.Contains(f.Class, "takeover") ||
			strings.Contains(f.Class, "leaked") || strings.Contains(f.Class, "injection") ||
			strings.Contains(f.Class, "xss") || strings.Contains(f.Class, "ssrf") ||
			strings.Contains(f.Class, "upload") || strings.Contains(f.Class, "jwt") ||
			strings.Contains(f.Class, "auth") || strings.Contains(f.Class, "ssti") ||
			strings.Contains(f.Class, "xxe") || strings.Contains(f.Class, "traversal") {
			return "confirmed"
		}
		return "likely"
	}
	if strings.Contains(strings.ToLower(f.Source), "nuclei") || strings.HasPrefix(strings.ToLower(f.Source), "scan/") {
		return "likely"
	}
	if f.CVE != "" {
		return "likely"
	}
	return "heuristic"
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// SeverityRank exposes severity ordering for reports/exports.
func SeverityRank(s string) int { return severityRank(s) }
