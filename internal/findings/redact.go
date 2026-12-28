package findings

import (
	"regexp"
	"strings"
)

type redactRule struct {
	name string
	re   *regexp.Regexp
}

var redactRules = []redactRule{
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"google-api-key", regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`)},
	{"github-token", regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{36,}`)},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,48}`)},
	{"stripe-live-key", regexp.MustCompile(`sk_live_[0-9A-Za-z]{24,}`)},
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}`)},
	{"bearer", regexp.MustCompile(`(?i)Bearer [A-Za-z0-9._~+/=\-]{16,}`)},
	{"email", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
	{"ipv4", regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)},
}

// RedactDocument returns a copy of doc with likely credentials, emails and
// internal IP addresses masked in the human-readable evidence fields.
func RedactDocument(doc Document) Document {
	out := doc
	out.Findings = make([]Finding, len(doc.Findings))
	copy(out.Findings, doc.Findings)
	for i := range out.Findings {
		f := &out.Findings[i]
		f.Evidence = redactStrings(f.Evidence)
		f.Verification = redactStrings(f.Verification)
		f.Reproduction = redactText(f.Reproduction)
		f.Notes = redactText(f.Notes)
		f.RawEvidence = append([]EvidenceRecord(nil), f.RawEvidence...)
		for j := range f.RawEvidence {
			f.RawEvidence[j].Evidence = redactText(f.RawEvidence[j].Evidence)
			f.RawEvidence[j].Reproduction = redactText(f.RawEvidence[j].Reproduction)
		}
	}
	out.Chains = make([]Chain, len(doc.Chains))
	copy(out.Chains, doc.Chains)
	for i := range out.Chains {
		out.Chains[i].Summary = redactText(out.Chains[i].Summary)
		out.Chains[i].Impact = redactText(out.Chains[i].Impact)
	}
	return out
}

func redactStrings(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = redactText(s)
	}
	return out
}

func redactText(s string) string {
	for _, r := range redactRules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			return "[REDACTED:" + r.name + "]"
		})
	}
	// Mask long token-shaped fragments that survive the named patterns.
	for _, field := range strings.Fields(s) {
		if len(field) > 32 && looksLikeToken(field) {
			s = strings.ReplaceAll(s, field, "[REDACTED:token]")
		}
	}
	return s
}

func looksLikeToken(s string) bool {
	letters, digits, symbols := 0, 0, 0
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			letters++
		case r >= '0' && r <= '9':
			digits++
		default:
			symbols++
		}
	}
	return letters >= 8 && digits >= 4 && symbols >= 2
}
