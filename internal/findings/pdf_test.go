package findings

import (
	"strings"
	"testing"
	"time"
)

func TestRenderPDFContainsFindingsAndCompliance(t *testing.T) {
	doc := BuildDocument([]Finding{{
		Fingerprint: "fp1", Asset: "https://a.test", Template: "sql-injection q",
		Value: "high sql-injection q", Severity: "high", Class: "sql-injection",
		Compliance: []string{"PCI DSS 6.5.1"}, Remediation: "Use parameterized queries.",
	}}, nil, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	pdf := string(RenderPDF(doc))
	for _, want := range []string{"%PDF-1.4", "Fal-X findings report", "sql-injection", "PCI DSS 6.5.1", "startxref", "%%EOF"} {
		if !strings.Contains(pdf, want) {
			t.Errorf("pdf missing %q", want)
		}
	}
	if !strings.Contains(pdf, "xref\n0 ") {
		t.Error("pdf missing xref table")
	}
}

func TestComplianceMapping(t *testing.T) {
	if got := complianceFor("sql-injection", "A03:2021 Injection", []string{"CWE-89"}); len(got) == 0 {
		t.Error("expected PCI/SOC/ISO mappings for SQL injection")
	}
	if got := complianceFor("mass-assignment", "API3:2023 Broken Object Property Level Authorization", []string{"CWE-915"}); len(got) == 0 {
		t.Error("expected API compliance mapping")
	}
}
