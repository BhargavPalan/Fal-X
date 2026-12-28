// Package verify re-checks reported exposures against the live target, read-only, and
// records whether each still holds.
//
// An exposure finding is a candidate: a recon source saw evidence of a weakness but did
// not confirm it is still there. This pass re-requests that evidence — the exposed file,
// the dangling CNAME — with no intrusive action, and writes a `verification` fact
// (confirmed, refuted or inconclusive) with the evidence behind it. A confirmed finding
// is re-asserted at high confidence so it outranks an unverified one; a refuted one is
// left marked stale. It never attempts a claim, a write or a credential submission:
// confirming is reading.
package verify

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/exposure"
	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources/native"
	"github.com/BhargavPalan/Fal-X/internal/store"
)

// source names this pass as the provenance of the facts it writes.
const source = "verify"

// Checker performs the read-only network checks a verifier needs. It is an interface so
// Run is tested without the live network.
type Checker interface {
	// Get fetches a URL read-only. reached is false when nothing answered.
	Get(ctx context.Context, rawURL string) (body []byte, status int, reached bool)
	// Resolves reports whether a host name resolves. It returns (false, nil) for a clean
	// NXDOMAIN and a non-nil error for any other failure.
	Resolves(ctx context.Context, host string) (bool, error)
}

// Summary counts the verdicts a run produced.
type Summary struct {
	Confirmed    int
	Refuted      int
	Inconclusive int
}

// Run verifies the tenant's reported exposures. Reads, network checks and writes are
// separated so a slow probe never holds a database transaction open.
func Run(ctx context.Context, db *store.DB, orgID int64, chk Checker) (Summary, error) {
	var sum Summary
	cands, err := readCandidates(ctx, db)
	if err != nil {
		return sum, err
	}
	results := make([]result, 0, len(cands))
	for _, c := range cands {
		v, ev := c.check(ctx, chk)
		switch v {
		case Confirmed:
			sum.Confirmed++
		case Refuted:
			sum.Refuted++
		default:
			sum.Inconclusive++
		}
		results = append(results, result{cand: c, verdict: v, evidence: ev})
	}
	return sum, writeResults(ctx, db, results)
}

// candidate is one reported finding to re-check.
type candidate interface {
	check(ctx context.Context, chk Checker) (Verdict, string)
	entityID() int64
	// confirmedFinding is the finding and exposure class to re-assert at high confidence
	// when the verdict is confirmed, so a confirmed exposure outranks an unverified one.
	confirmedFinding() (value, class string)
	label() string
	// assetHint and exactFingerprint map a candidate back to normalized finding rows
	// for automatic fixed/regressed lifecycle updates.
	assetHint() string
	exactFingerprint() (string, bool)
}

// exposedFileCand is a served sensitive file to re-request by its URL.
type exposedFileCand struct {
	id           int64
	rawURL       string
	signature    string
	class        string
	findingValue string
}

func (c exposedFileCand) entityID() int64 { return c.id }
func (c exposedFileCand) label() string   { return c.class }
func (c exposedFileCand) assetHint() string {
	if u, err := url.Parse(c.rawURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return c.rawURL
}
func (c exposedFileCand) exactFingerprint() (string, bool) { return "", false }
func (c exposedFileCand) confirmedFinding() (string, string) {
	return c.findingValue + " (verified)", c.class
}
func (c exposedFileCand) check(ctx context.Context, chk Checker) (Verdict, string) {
	// Soft-404 guard: a host that answers 200 to a random path matches any weak signature,
	// so confirming from a body check would be a false positive. This mirrors the guard the
	// original probe (native.ExposedFiles) applies before it records a hit at all.
	_, rndStatus, rndReached := chk.Get(ctx, baseOf(c.rawURL)+"/falx-nonexistent-9f3a2b1c")
	catchAll := rndReached && rndStatus == 200
	body, status, reached := chk.Get(ctx, c.rawURL)
	return verifyExposedFile(reached, catchAll, status, body, c.signature)
}

// takeoverCand is a host whose CNAME points at a takeover-prone service.
type takeoverCand struct {
	id       int64
	host     string
	cname    string
	provider string
}

func (c takeoverCand) entityID() int64                  { return c.id }
func (c takeoverCand) label() string                    { return "takeover" }
func (c takeoverCand) assetHint() string                { return c.host }
func (c takeoverCand) exactFingerprint() (string, bool) { return "", false }
func (c takeoverCand) confirmedFinding() (string, string) {
	return "critical subdomain-takeover-confirmed " + c.provider, "takeover"
}
func (c takeoverCand) check(ctx context.Context, chk Checker) (Verdict, string) {
	stillFingerprinted := exposure.TakeoverProvider(c.cname) != ""
	resolves, err := chk.Resolves(ctx, strings.TrimSuffix(c.cname, "."))
	return verifyTakeover(stillFingerprinted, resolves, err)
}

// result pairs a candidate with its verdict.
type result struct {
	cand     candidate
	verdict  Verdict
	evidence string
}

// baseOf returns the scheme://host of a URL, for probing a sibling path on the same host.
func baseOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return u.Scheme + "://" + u.Host
}

// readCandidates collects the exposures worth re-checking in one transaction, which is
// closed before any network call.
func readCandidates(ctx context.Context, db *store.DB) ([]candidate, error) {
	var cands []candidate
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		files, err := readExposedFiles(ctx, tx)
		if err != nil {
			return err
		}
		takeovers, err := readTakeovers(ctx, tx)
		if err != nil {
			return err
		}
		replays, err := readReplayCandidates(ctx, tx)
		if err != nil {
			return err
		}
		cands = append(cands, files...)
		cands = append(cands, takeovers...)
		cands = append(cands, replays...)
		return nil
	})
	return cands, err
}

// readReplayCandidates builds re-check candidates from normalized findings that
// have a replayable stored curl reproduction and a deterministic predicate.
func readReplayCandidates(ctx context.Context, tx *sql.Tx) ([]candidate, error) {
	all, err := findings.List(ctx, tx)
	if err != nil {
		return nil, err
	}
	var out []candidate
	seen := map[string]bool{}
	for _, f := range all {
		if f.Suppressed || f.Status == findings.StatusFalsePos || f.Status == findings.StatusAcceptedRisk {
			continue
		}
		if f.Reproduction == "" || !supportedReplayClass(f.Class) {
			continue
		}
		if seen[f.Fingerprint] {
			continue
		}
		if _, ok := parseCurlCommand(f.Reproduction); !ok {
			// Boolean SQLi reproductions contain two curl commands separated by " ; ".
			if !(f.Class == "sql-injection" && strings.Contains(f.Reproduction, " ; ")) {
				continue
			}
			parts := strings.SplitN(f.Reproduction, " ; ", 2)
			if _, okA := parseCurlCommand(parts[0]); !okA {
				continue
			}
			if _, okB := parseCurlCommand(parts[1]); !okB {
				continue
			}
		}
		if f.EntityID == 0 {
			continue
		}
		seen[f.Fingerprint] = true
		out = append(out, replayCand{id: f.EntityID, f: f})
	}
	return out, nil
}

// readExposedFiles finds URL entities whose path is a known sensitive file, each the
// evidence of an exposed-file finding.
func readExposedFiles(ctx context.Context, tx *sql.Tx) ([]candidate, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, key FROM entity WHERE type = 'url'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []candidate
	for rows.Next() {
		var id int64
		var rawURL string
		if err := rows.Scan(&id, &rawURL); err != nil {
			return nil, err
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		sig, class, value, ok := native.SensitiveFileSignature(u.Path)
		if !ok {
			continue
		}
		out = append(out, exposedFileCand{id: id, rawURL: rawURL, signature: sig, class: class, findingValue: value})
	}
	return out, rows.Err()
}

// readTakeovers finds hosts whose CNAME still names a takeover-prone service.
func readTakeovers(ctx context.Context, tx *sql.Tx) ([]candidate, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT e.id, e.key, f.value
		FROM entity_fact f JOIN entity e ON e.id = f.entity_id
		WHERE e.type = 'host' AND f.key = 'cname'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []candidate
	for rows.Next() {
		var id int64
		var host, cname string
		if err := rows.Scan(&id, &host, &cname); err != nil {
			return nil, err
		}
		if p := exposure.TakeoverProvider(cname); p != "" {
			out = append(out, takeoverCand{id: id, host: host, cname: cname, provider: p})
		}
	}
	return out, rows.Err()
}

// writeResults records each verdict in one transaction. A confirmation also re-asserts
// the finding at high confidence so it is ranked above an unverified one.
func writeResults(ctx context.Context, db *store.DB, results []result) error {
	if len(results) == 0 {
		return nil
	}
	return db.InTx(ctx, func(tx *sql.Tx) error {
		all, err := findings.List(ctx, tx)
		if err != nil {
			return err
		}
		for _, r := range results {
			ref := graph.Ref(r.cand.entityID())
			value := fmt.Sprintf("%s %s - %s", r.verdict, r.cand.label(), r.evidence)
			if err := graph.AddFact(ctx, tx, ref, "verification", value, source, false, r.verdict.confidence(), 0); err != nil {
				return err
			}
			if r.verdict == Confirmed {
				fv, class := r.cand.confirmedFinding()
				if err := graph.AddFact(ctx, tx, ref, "finding", fv, source, false, 0.95, 0); err != nil {
					return err
				}
				if err := graph.AddFact(ctx, tx, ref, "exposure", class, source, false, 0.95, 0); err != nil {
					return err
				}
			}
			if err := updateLifecycle(ctx, tx, all, r.cand, r.verdict); err != nil {
				return err
			}
		}
		return nil
	})
}

// updateLifecycle maps verification verdicts onto finding triage statuses:
// confirmed findings become confirmed (or regressed if previously fixed), and
// refuted findings become fixed. Operator decisions (false-positive,
// accepted-risk) are never overwritten.
func updateLifecycle(ctx context.Context, tx *sql.Tx, all []findings.Finding, cand candidate, verdict Verdict) error {
	var targets []findings.Finding
	if fp, ok := cand.exactFingerprint(); ok {
		for _, f := range all {
			if f.Fingerprint == fp {
				targets = append(targets, f)
			}
		}
	} else {
		hint := strings.ReplaceAll(strings.ToLower(cand.label()), "_", "-")
		host := hostHint(cand.assetHint())
		for _, f := range all {
			if hostHint(f.Asset) != host {
				continue
			}
			cls := strings.ReplaceAll(strings.ToLower(f.Class), "_", "-")
			if hint == "" || cls == "" {
				continue
			}
			if strings.Contains(cls, hint) || strings.Contains(hint, cls) {
				targets = append(targets, f)
			}
		}
	}
	for _, t := range targets {
		switch verdict {
		case Confirmed:
			if t.Status == findings.StatusFixed {
				if err := findings.SetStatus(ctx, tx, t.Fingerprint, findings.StatusRegressed); err != nil {
					return err
				}
			} else if t.Status == "" || t.Status == findings.StatusOpen {
				if err := findings.SetStatus(ctx, tx, t.Fingerprint, findings.StatusConfirmed); err != nil {
					return err
				}
			}
		case Refuted:
			if t.Status == "" || t.Status == findings.StatusOpen || t.Status == findings.StatusConfirmed || t.Status == findings.StatusRegressed {
				if err := findings.SetStatus(ctx, tx, t.Fingerprint, findings.StatusFixed); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func hostHint(asset string) string {
	a := strings.TrimSpace(asset)
	if strings.Contains(a, "://") {
		if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, ok := strings.Cut(a, ":"); ok && !strings.Contains(a, "://") {
		return strings.ToLower(h)
	}
	return strings.ToLower(a)
}
