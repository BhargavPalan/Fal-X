package prioritize

import "testing"

func TestDedupRootCauseCollapsesSameHostTemplate(t *testing.T) {
	in := []Ranked{
		{Asset: "https://a.test/one", Source: "scanner", Finding: Finding{Template: "reflected-xss q", Severity: "high"}, Result: Result{Score: 30}},
		{Asset: "https://a.test/two", Source: "scanner", Finding: Finding{Template: "reflected-xss q", Severity: "high"}, Result: Result{Score: 30}},
		{Asset: "https://b.test/one", Source: "scanner", Finding: Finding{Template: "reflected-xss q", Severity: "high"}, Result: Result{Score: 30}},
		{Asset: "https://a.test/one", Source: "scanner", Finding: Finding{Template: "sql-injection id", Severity: "high"}, Result: Result{Score: 40}},
	}
	out := dedupRootCause(in)
	if len(out) != 3 {
		t.Fatalf("dedup produced %d rows, want 3: %+v", len(out), out)
	}
	var xssOnA *Ranked
	for i := range out {
		if out[i].Asset == "https://a.test/one" && out[i].Finding.Template == "reflected-xss q" {
			xssOnA = &out[i]
		}
	}
	if xssOnA == nil || xssOnA.Occurrences != 2 {
		t.Errorf("expected xss on a.test collapsed with 2 occurrences, got %+v", xssOnA)
	}
	if hostKey("https://Example.TEST:8443/a?b=1") != "example.test:8443" {
		t.Errorf("hostKey parsed wrongly")
	}
}
