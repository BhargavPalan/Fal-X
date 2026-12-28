package main

import (
	"errors"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/monitor"
)

func TestGateBaselineMatchingAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	f := findings.Finding{Fingerprint: "abcdef123456", Class: "sql-injection", Asset: "https://app.test/x"}
	active := []gateBaselineEntry{{Fingerprint: "abcdef", Expires: "2027-01-01"}}
	if !matchesBaseline(active, f, now) {
		t.Error("matching prefix baseline should suppress")
	}
	expired := []gateBaselineEntry{{Fingerprint: "abcdef", Expires: "2026-12-01"}}
	if matchesBaseline(expired, f, now) {
		t.Error("expired baseline must not suppress")
	}
	byRule := []gateBaselineEntry{{Class: "sql-injection", Asset: "app.test", Expires: "2027-01-01"}}
	if !matchesBaseline(byRule, f, now) {
		t.Error("class/asset baseline should suppress")
	}
	if matchesBaseline([]gateBaselineEntry{{Class: "xss"}}, f, now) {
		t.Error("different class must not suppress")
	}
}

func TestGateCommandUsage(t *testing.T) {
	t.Setenv("FALX_DSN", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PGDSN", "")
	if err := runSubcommand(t, "gate", []string{"extra"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("gate positional arg exit = %d (%v)", exitCode(err), err)
	}
	if err := runSubcommand(t, "gate", []string{"--fail-on", "bogus"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("invalid severity exit = %d (%v)", exitCode(err), err)
	}
	err := runSubcommand(t, "gate", []string{"--fail-on", "high"})
	if exitCode(err) != logging.StatusUsage || !errors.Is(err, err) || err == nil {
		t.Errorf("gate without DSN: exit %d (%v)", exitCode(err), err)
	}
}

func TestFindingsPlaybookAndSimulateHelpers(t *testing.T) {
	m, ok := findings.Playbook("sql-injection")
	if !ok || m.Remediation == "" || len(m.CWE) == 0 {
		t.Errorf("playbook = %+v ok=%v", m, ok)
	}
	mk := func(asset, value string) findings.Finding {
		meta := findings.Classify(value)
		return findings.Finding{Fingerprint: findings.Fingerprint(asset, value), Asset: asset, Value: value, Severity: "high", Class: meta.Class, Confidence: "confirmed", Status: findings.StatusOpen}
	}
	all := []findings.Finding{
		mk("https://app.test/.env", "high exposed-env-file"),
		mk("https://app.test/login", "high default-credentials admin/admin"),
	}
	before, after := findings.SimulateFix(all, map[string]bool{all[1].Fingerprint: true})
	if len(before) == 0 || len(after) >= len(before) {
		t.Errorf("simulate fix should reduce chains: before=%d after=%d", len(before), len(after))
	}
}

func TestFilterBaselinedMonitorEvents(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	entries := []gateBaselineEntry{{Class: "sql-injection", Asset: "a.test", Expires: "2027-01-01"}}
	events := []monitor.ChangeEvent{
		{Type: "changed", Key: "https://a.test", Detail: "finding=high sql-injection q", Severity: "high"},
		{Type: "changed", Key: "https://a.test", Detail: "tech=nginx", Severity: "info"},
	}
	kept := filterBaselinedEvents(events, entries, now)
	if len(kept) != 1 || kept[0].Detail != "tech=nginx" {
		t.Errorf("baseline filtering kept %+v", kept)
	}
}
