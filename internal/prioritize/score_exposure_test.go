package prioritize

import "testing"

func TestExposurePoints(t *testing.T) {
	cases := map[string]int{
		"subdomain-takeover-confirmed":  25,
		"leaked-secret":                 25,
		"open-cloud-bucket":             20,
		"origin-ip-exposed":             15,
		"graphql-introspection-enabled": 8,
		"exposed-sourcemap":             12,
		"exposed-svn-repository":        10,
		"exposed-ds-store":              3,
		"email-spoofable-no-spf-dmarc":  5,
		"sql-injection":                 18,
		"path-traversal":                15,
		"reflected-xss":                 10,
		"exposed-debug-endpoint":        12,
		"exposed-spring-actuator":       12,
		"exposed-tomcat-manager":        12,
		"exposed-admin-interface":       6,
		"open-redirect":                 6,
		"csrf-missing-token":            6,
		"exposed-metrics":               4,
		"exposed-server-info":           6,
		"exposed-directory-listing":     4,
		"cookie-missing-httponly":       5,
		"cookie-missing-secure":         4,
		"CVE-2021-1234":                 0, // a CVE template carries no exposure class
		"":                              0,
	}
	for template, want := range cases {
		if got, _ := exposurePoints(template); got != want {
			t.Errorf("exposurePoints(%q) = %d, want %d", template, got, want)
		}
	}
}

func TestScoreCountsExposureAndReasonsSum(t *testing.T) {
	// A "medium" takeover finding: severity gives 20, exposure class adds 25.
	r := Score(Input{Severity: "medium", Exposure: "subdomain-takeover-confirmed"})
	sum := 0
	hasExposure := false
	for _, w := range r.Why {
		sum += w.Points
		if w.Signal == "exposure" && w.Points == 25 {
			hasExposure = true
		}
	}
	if !hasExposure {
		t.Errorf("expected a 25-point exposure reason, got %+v", r.Why)
	}
	if sum != r.Score {
		t.Errorf("reasons sum to %d but score is %d", sum, r.Score)
	}
	if r.Score < 45 {
		t.Errorf("a takeover should score meaningfully, got %d", r.Score)
	}
}
