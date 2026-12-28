package findings

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestClassifyMapsCommonFindingClasses(t *testing.T) {
	cases := map[string]string{
		"high sql-injection id":                       "sql-injection",
		"critical unrestricted-file-upload-exec file": "unrestricted-file-upload",
		"high leaked-secret aws-access-key":           "leaked-secret",
		"high jwt-tamper-accepted":                    "jwt",
		"high stored-xss message":                     "stored-xss",
		"medium host-header-injection Host":           "host-header-injection",
		"high CVE-2021-44228":                         "cve",
		"low unknown-thing":                           "general",
	}
	for value, want := range cases {
		m := Classify(value)
		if m.Class != want {
			t.Errorf("Classify(%q).Class = %q, want %q", value, m.Class, want)
		}
		if want != "general" && (m.Remediation == "" || m.OWASP == "") {
			t.Errorf("Classify(%q) missing remediation/OWASP: %+v", value, m)
		}
	}
	if m := Classify("high reflected-xss q"); len(m.CWE) == 0 || m.CWE[0] != "CWE-79" {
		t.Errorf("reflected-xss meta = %+v", m)
	}
}

func TestFingerprintStableAndDistinct(t *testing.T) {
	a := Fingerprint("https://a.test/x", "high reflected-xss q")
	b := Fingerprint("https://a.test/x", "high reflected-xss q")
	c := Fingerprint("https://a.test/x", "high sql-injection q")
	if a != b {
		t.Fatal("fingerprint is not stable")
	}
	if a == c {
		t.Fatal("distinct findings must have distinct fingerprints")
	}
}

func TestBuildChainsCorrelatesSameHostFindings(t *testing.T) {
	mk := func(asset, value string) Finding {
		m := Classify(value)
		return Finding{
			Fingerprint: Fingerprint(asset, value), Asset: asset, Value: value,
			Severity: "high", Class: m.Class, Confidence: "confirmed", Status: StatusOpen,
			Remediation: m.Remediation,
		}
	}
	all := []Finding{
		mk("https://app.test/.env", "high exposed-env-file"),
		mk("https://app.test/login", "high default-credentials admin/admin"),
		mk("https://app.test/search", "high sql-injection q"),
		mk("https://other.test/", "high sql-injection q"),
	}
	chains := BuildChains(all)
	var sawCreds, sawInjection bool
	for _, c := range chains {
		if c.Host != "app.test" {
			continue
		}
		switch c.Title {
		case "Exposed secrets enable authentication or token bypass":
			sawCreds = true
		case "Injection flaw on an application with exposed secrets":
			sawInjection = true
		}
		if c.Confidence != "confirmed" || len(c.Steps) < 2 || c.Remediation == nil {
			t.Errorf("chain missing evidence metadata: %+v", c)
		}
	}
	if !sawCreds || !sawInjection {
		t.Errorf("expected secret/auth and injection/secret chains, got %+v", chains)
	}
	for i := range all {
		all[i].Status = StatusFalsePos
	}
	if got := BuildChains(all); len(got) != 0 {
		t.Errorf("false-positive findings must not produce chains: %+v", got)
	}
}

func TestRenderReportFormatsEscapeAndShape(t *testing.T) {
	f := Finding{
		Fingerprint: "abc123", Asset: "https://app.test/search?q=<x>", Severity: "high",
		Template: "reflected-xss q", Value: "high reflected-xss q", Class: "reflected-xss",
		CWE: []string{"CWE-79"}, OWASP: owaspInjection, Confidence: "confirmed",
		Status: StatusOpen, Evidence: []string{"<script>alert(1)</script>"},
		Reproduction: "curl -sSk 'https://app.test/search?q=x'", Remediation: "Encode output.",
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}
	doc := BuildDocument([]Finding{f}, []Chain{{
		ID: "c1", Title: "Chain <title>", Severity: "high", Confidence: "confirmed", Host: "app.test",
		Steps: []ChainStep{{Asset: f.Asset, Finding: f.Value, Why: "x"}}, Remediation: []string{"Fix it"},
	}}, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	md, err := RenderReport(doc, "md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Attack chains", "Fingerprint", "CWE-79", "Reproduction", "Encode output"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	html, err := RenderReport(doc, "html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(html), "<script>alert(1)</script>") || !strings.Contains(string(html), "&lt;script&gt;") {
		t.Errorf("HTML report did not escape content")
	}
	if !strings.Contains(string(html), "<!doctype html>") {
		t.Errorf("HTML report missing document shell")
	}
	csvOut, err := RenderReport(doc, "csv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(csvOut)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "fingerprint,severity") {
		t.Errorf("unexpected CSV: %q", csvOut)
	}
	js, err := RenderReport(doc, "json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"schema_version": 2`) || !strings.Contains(string(js), `"chains"`) {
		t.Errorf("unexpected JSON: %s", js)
	}
	ticket := TicketFor(f)
	if !strings.Contains(ticket.Title, "reflected-xss") || !strings.Contains(ticket.Body, "Reproduction") {
		t.Errorf("ticket = %+v", ticket)
	}
}

func TestListAndTriageLifecycle(t *testing.T) {
	db := storetest.NewTestDB(t) // skipped unless FALX_TEST_DSN is set
	ctx := context.Background()
	slug := fmt.Sprintf("findings-%d", time.Now().UnixNano())
	orgID, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE slug = $1", slug) })
	scoped, _ := db.WithOrg(ctx, orgID)
	value := "high reflected-xss q"
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		u, err := graph.Resolve(ctx, tx, orgID, graph.TypeURL, "https://app.test/search?q=1", "https://app.test/search?q=1", 1)
		if err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, u, "finding", value, "native/webvuln", false, 0.9, 0); err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, u, "evidence", value+" | payload reflected", "native/webvuln", false, 0.9, 0); err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, u, "reproduction", value+" | curl -sSk 'https://app.test/search?q=1'", "native/webvuln", false, 0.9, 0); err != nil {
			return err
		}
		raw := `{"finding":"` + value + `","exposure":"reflected_xss","evidence":"payload reflected","reproduction":"curl -sSk 'https://app.test/search?q=1'"}`
		return graph.AddFact(ctx, tx, u, "evidence_json", raw, "native/webvuln", false, 0.9, 0)
	}); err != nil {
		t.Fatal(err)
	}
	var all []Finding
	var updated Finding
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		all, err = List(ctx, tx)
		if err != nil {
			return err
		}
		status := StatusConfirmed
		assignee := "alice"
		notes := "needs fix"
		due := "2027-01-15"
		updated, err = ApplyTriage(ctx, tx, all[0].Fingerprint[:12], TriagePatch{
			Status: &status, Assignee: &assignee, Notes: &notes, DueDate: &due,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Class != "reflected-xss" || all[0].Confidence != "confirmed" ||
		len(all[0].Evidence) != 1 || all[0].Reproduction == "" || len(all[0].RawEvidence) != 1 {
		t.Fatalf("normalized finding incomplete: %+v", all)
	}
	if updated.Status != StatusConfirmed || updated.Assignee != "alice" || updated.DueDate == nil {
		t.Errorf("triage update not applied: %+v", updated)
	}
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		if err := SetStatus(ctx, tx, all[0].Fingerprint, StatusFalsePos); err != nil {
			return err
		}
		return SetStatus(ctx, tx, all[0].Fingerprint, StatusRegressed)
	}); err != nil {
		t.Fatal(err)
	}
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		got, err := Get(ctx, tx, all[0].Fingerprint)
		if err != nil {
			return err
		}
		if got.Status != StatusFalsePos {
			t.Errorf("SetStatus must not override an operator false-positive decision, got %q", got.Status)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
