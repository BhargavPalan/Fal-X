package findings

import (
	"strings"
	"testing"
	"time"
)

func TestRedactDocumentMasksSecretsAndKeepsShape(t *testing.T) {
	doc := BuildDocument([]Finding{{
		Fingerprint: "fp1",
		Evidence: []string{
			"aws key AKIAIOSFODNN7EXAMPLE",
			"contact admin@example.com from 10.0.0.5",
			"Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
		},
		Reproduction: "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345' https://10.0.0.5/",
	}}, nil, time.Now())
	out := RedactDocument(doc)
	joined := strings.Join(out.Findings[0].Evidence, " ") + " " + out.Findings[0].Reproduction
	for _, leaked := range []string{"AKIAIOSFODNN7EXAMPLE", "admin@example.com", "10.0.0.5", "abcdefghijklmnopqrstuvwxyz012345"} {
		if strings.Contains(joined, leaked) {
			t.Errorf("redacted document still contains %q: %s", leaked, joined)
		}
	}
	if len(out.Findings[0].Evidence) != 3 {
		t.Errorf("redaction changed evidence shape: %+v", out.Findings[0].Evidence)
	}
}
