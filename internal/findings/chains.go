package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// ChainStep is one finding used in an attack chain.
type ChainStep struct {
	Asset       string `json:"asset"`
	Finding     string `json:"finding"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Class       string `json:"class,omitempty"`
	Why         string `json:"why"`
}

// Chain is a correlated attack path assembled from multiple findings.
type Chain struct {
	ID          string      `json:"id"`
	Title       string      `json:"title"`
	Severity    string      `json:"severity"`
	Confidence  string      `json:"confidence"`
	Summary     string      `json:"summary"`
	Host        string      `json:"host,omitempty"`
	Steps       []ChainStep `json:"steps"`
	Remediation []string    `json:"remediation,omitempty"`
	// Impact is the combined consequence if the steps are exploited together.
	Impact string `json:"impact,omitempty"`
}

type chainRule struct {
	id       string
	title    string
	severity string
	impact   string
	summary  string
	// left and right are class sets; a chain fires when one finding matches each
	// side on the same host (or, when sameAsset is true, on the same asset).
	left      map[string]bool
	right     map[string]bool
	sameAsset bool
	whyLeft   string
	whyRight  string
}

var (
	secretClasses = map[string]bool{
		"leaked-secret": true, "exposed-git": true, "exposed-env": true, "exposed-config": true, "exposed-backup": true,
	}
	authClasses = map[string]bool{
		"default-credentials": true, "authentication-bypass": true, "access-control-bypass": true, "jwt": true,
	}
	xssClasses   = map[string]bool{"reflected-xss": true, "stored-xss": true}
	adminClasses = map[string]bool{
		"exposed-admin": true, "debug-endpoint": true, "exposed-actuator": true,
		"exposed-server-status": true, "exposed-nginx-status": true,
	}
	execClasses = map[string]bool{
		"os-command-injection": true, "ssti": true, "sql-injection": true, "xxe": true,
		"unrestricted-file-upload": true,
	}
)

var chainRules = []chainRule{
	{
		id: "default-creds-admin", title: "Default credentials reach an exposed admin interface",
		severity: "critical", impact: "An attacker can log in with default credentials and control the exposed administrative surface.",
		summary: "Default credentials were found alongside an exposed admin or debug interface on the same host.",
		left:    map[string]bool{"default-credentials": true}, right: adminClasses,
		whyLeft: "valid default credentials", whyRight: "administrative or debug surface is reachable",
	},
	{
		id: "auth-bypass-idor", title: "Authentication bypass with IDOR exposes other users' objects",
		severity: "critical", impact: "An attacker can bypass authentication and read or modify other users' objects directly.",
		summary: "An authentication/access bypass and an object-level authorization flaw exist on the same host.",
		left:    authClasses, right: map[string]bool{"idor": true},
		whyLeft: "authentication or access control can be bypassed", whyRight: "object identifiers are not authorized per user",
	},
	{
		id: "secret-auth", title: "Exposed secrets enable authentication or token bypass",
		severity: "critical", impact: "Exposed secret material can be used with an authentication weakness to take over accounts or administrative access.",
		summary: "Secret/source exposure and an authentication or access weakness exist on the same host.",
		left:    secretClasses, right: authClasses,
		whyLeft: "secret or source material is exposed", whyRight: "authentication or token validation is weak",
	},
	{
		id: "injection-with-secrets", title: "Injection flaw on an application with exposed secrets",
		severity: "critical", impact: "An attacker can exploit injection to read or alter data and may obtain credentials from exposed secrets.",
		summary: "A code/data injection flaw was found alongside exposed secret or source material on the same host.",
		left:    execClasses, right: secretClasses,
		whyLeft: "injection or code execution is possible", whyRight: "secrets or source are exposed",
	},
	{
		id: "ssrf-internal-surface", title: "SSRF can reach exposed internal or admin surface",
		severity: "high", impact: "An attacker can use SSRF to pivot to internal services and reach admin/debug surfaces.",
		summary: "SSRF and an exposed admin/debug/config surface exist on the same host.",
		left:    map[string]bool{"ssrf": true}, right: adminClasses,
		whyLeft: "the server can be made to fetch attacker-controlled URLs", whyRight: "an internal/admin surface is exposed",
	},
	{
		id: "open-redirect-ssrf", title: "Open redirect can bypass SSRF destination controls",
		severity: "high", impact: "An attacker can chain an allowed redirect into SSRF against internal destinations.",
		summary: "An open redirect and an SSRF sink exist on the same host.",
		left:    map[string]bool{"open-redirect": true}, right: map[string]bool{"ssrf": true},
		whyLeft: "redirect target is attacker-controlled", whyRight: "server-side URL fetching is possible",
	},
	{
		id: "xss-csrf", title: "XSS with missing CSRF token enables state-changing attacks",
		severity: "high", impact: "An attacker can execute script in a victim's session and submit state-changing forms.",
		summary: "Cross-site scripting and a CSRF-missing-token finding exist on the same host.",
		left:    xssClasses, right: map[string]bool{"csrf": true},
		whyLeft: "script can run in a victim's browser", whyRight: "state-changing forms lack anti-CSRF protection",
	},
	{
		id: "source-secret", title: "Source disclosure exposes secret material",
		severity: "high", impact: "An attacker can reconstruct source or configuration and extract live credentials or keys.",
		summary: "Source/repository exposure and leaked secret findings exist on the same host.",
		left:    map[string]bool{"exposed-git": true, "exposed-backup": true, "exposed-sourcemap": true},
		right:   map[string]bool{"leaked-secret": true},
		whyLeft: "source or backup files are downloadable", whyRight: "a live credential or key was exposed",
	},
	{
		id: "host-header-open-redirect", title: "Host header injection with open redirect",
		severity: "medium", impact: "An attacker can poison generated links and redirect users to attacker-controlled hosts.",
		summary: "Host header injection and an open redirect exist on the same host.",
		left:    map[string]bool{"host-header-injection": true}, right: map[string]bool{"open-redirect": true},
		whyLeft: "the Host/forwarded header is reflected", whyRight: "redirect destination is attacker-controlled",
	},
}

// BuildChains correlates normalized findings into evidence-backed attack chains.
func BuildChains(all []Finding) []Chain {
	// Skip explicitly dismissed or suppressed findings from chain building.
	active := make([]Finding, 0, len(all))
	for _, f := range all {
		if f.Suppressed || f.Status == StatusFalsePos || f.Status == StatusAcceptedRisk || f.Status == StatusFixed {
			continue
		}
		active = append(active, f)
	}
	byHost := map[string][]Finding{}
	for _, f := range active {
		h := hostOf(f.Asset)
		if h != "" {
			byHost[h] = append(byHost[h], f)
		}
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []Chain
	seenPair := map[string]bool{}
	for _, host := range hosts {
		list := byHost[host]
		for _, rule := range chainRules {
			var left, right []Finding
			for _, f := range list {
				if rule.left[f.Class] {
					left = append(left, f)
				}
				if rule.right[f.Class] {
					right = append(right, f)
				}
			}
			if len(left) == 0 || len(right) == 0 {
				continue
			}
			// Use the strongest finding on each side (severity then confirmed).
			sortByStrength(left)
			sortByStrength(right)
			l, r := left[0], right[0]
			if l.Fingerprint == r.Fingerprint {
				continue
			}
			key := rule.id + "|" + host
			if seenPair[key] {
				continue
			}
			seenPair[key] = true
			steps := []ChainStep{
				stepOf(l, rule.whyLeft),
				stepOf(r, rule.whyRight),
			}
			// Add any additional distinct findings on either side for completeness.
			for _, extra := range append(left[1:], right[1:]...) {
				dup := false
				for _, s := range steps {
					if s.Fingerprint == extra.Fingerprint {
						dup = true
						break
					}
				}
				if !dup && len(steps) < 5 {
					why := "additional related weakness"
					steps = append(steps, stepOf(extra, why))
				}
			}
			h := sha256.Sum256([]byte("chain\x00" + key))
			chain := Chain{
				ID:         hex.EncodeToString(h[:8]),
				Title:      rule.title,
				Severity:   rule.severity,
				Confidence: chainConfidence(steps, list),
				Summary:    rule.summary,
				Host:       host,
				Steps:      steps,
				Impact:     rule.impact,
			}
			chain.Remediation = chainRemediation(steps, list)
			out = append(out, chain)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if SeverityRank(out[i].Severity) != SeverityRank(out[j].Severity) {
			return SeverityRank(out[i].Severity) > SeverityRank(out[j].Severity)
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// SimulateFix returns the attack chains before and after treating the given
// finding fingerprints as fixed, so a reader can see which chains break.
func SimulateFix(all []Finding, fixed map[string]bool) (before, after []Chain) {
	before = BuildChains(all)
	remaining := make([]Finding, 0, len(all))
	for _, f := range all {
		if fixed[f.Fingerprint] {
			continue
		}
		remaining = append(remaining, f)
	}
	after = BuildChains(remaining)
	return before, after
}

func stepOf(f Finding, why string) ChainStep {
	return ChainStep{Asset: f.Asset, Finding: f.Value, Fingerprint: f.Fingerprint, Class: f.Class, Why: why}
}

func sortByStrength(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		if SeverityRank(list[i].Severity) != SeverityRank(list[j].Severity) {
			return SeverityRank(list[i].Severity) > SeverityRank(list[j].Severity)
		}
		if list[i].Confidence != list[j].Confidence {
			return confidenceRank(list[i].Confidence) > confidenceRank(list[j].Confidence)
		}
		return list[i].Fingerprint < list[j].Fingerprint
	})
}

func confidenceRank(c string) int {
	switch c {
	case "confirmed":
		return 3
	case "likely":
		return 2
	default:
		return 1
	}
}

func chainConfidence(steps []ChainStep, list []Finding) string {
	total, confirmed := 0, 0
	for _, s := range steps {
		for _, f := range list {
			if f.Fingerprint == s.Fingerprint {
				total++
				if f.Confidence == "confirmed" {
					confirmed++
				}
			}
		}
	}
	switch {
	case total > 0 && confirmed == total:
		return "confirmed"
	case confirmed > 0:
		return "likely"
	default:
		return "heuristic"
	}
}

func chainRemediation(steps []ChainStep, list []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range steps {
		for _, f := range list {
			if f.Fingerprint == s.Fingerprint && f.Remediation != "" && !seen[f.Remediation] {
				seen[f.Remediation] = true
				out = append(out, f.Remediation)
			}
		}
	}
	return out
}

func hostOf(asset string) string {
	a := strings.TrimSpace(asset)
	if strings.Contains(a, "://") {
		if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	// Strip a :port from host/service keys.
	if h, _, ok := strings.Cut(a, ":"); ok && !strings.Contains(a, "://") {
		if !strings.Contains(h, " ") {
			return strings.ToLower(h)
		}
	}
	return strings.ToLower(a)
}
