package findings

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Document is the normalized machine-readable export payload.
type Document struct {
	SchemaVersion int       `json:"schema_version"`
	Generated     time.Time `json:"generated"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
	Chains        []Chain   `json:"chains"`
}

// Summary counts findings by status, severity and confidence.
type Summary struct {
	Total        int            `json:"total"`
	Open         int            `json:"open"`
	ByStatus     map[string]int `json:"by_status"`
	BySeverity   map[string]int `json:"by_severity"`
	ByConfidence map[string]int `json:"by_confidence"`
	Chains       int            `json:"chains"`
}

// BuildDocument assembles a sorted export document.
func BuildDocument(all []Finding, chains []Chain, generated time.Time) Document {
	fs := append([]Finding(nil), all...)
	sort.SliceStable(fs, func(i, j int) bool {
		if SeverityRank(fs[i].Severity) != SeverityRank(fs[j].Severity) {
			return SeverityRank(fs[i].Severity) > SeverityRank(fs[j].Severity)
		}
		if fs[i].Asset != fs[j].Asset {
			return fs[i].Asset < fs[j].Asset
		}
		return fs[i].Value < fs[j].Value
	})
	if chains == nil {
		chains = []Chain{}
	}
	if fs == nil {
		fs = []Finding{}
	}
	sum := Summary{
		Total: len(fs), ByStatus: map[string]int{}, BySeverity: map[string]int{},
		ByConfidence: map[string]int{}, Chains: len(chains),
	}
	for _, f := range fs {
		if f.Status == StatusOpen || f.Status == "" {
			sum.Open++
		}
		sum.ByStatus[f.Status]++
		sum.BySeverity[strings.ToLower(f.Severity)]++
		sum.ByConfidence[f.Confidence]++
	}
	return Document{SchemaVersion: 2, Generated: generated.UTC(), Summary: sum, Findings: fs, Chains: chains}
}

// RenderReport renders normalized findings and chains as md, html, json or csv.
func RenderReport(doc Document, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	case "md", "markdown":
		return []byte(RenderMarkdown(doc)), nil
	case "html":
		return []byte(RenderHTML(doc)), nil
	case "csv":
		return RenderCSV(doc)
	case "pdf":
		return RenderPDF(doc), nil
	default:
		return nil, fmt.Errorf("unknown export format %q (expected md, html, json, csv or pdf)", format)
	}
}

// RenderMarkdown renders a ticket-ready Markdown report with findings and chains.
func RenderMarkdown(doc Document) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# Fal-X findings report\n\n")
	w("Generated %s.\n\n", doc.Generated.Format(time.RFC3339))
	w("**%d** findings (%d open), **%d** attack chains.\n\n", doc.Summary.Total, doc.Summary.Open, doc.Summary.Chains)

	if len(doc.Chains) > 0 {
		w("## Attack chains (%d)\n\n", len(doc.Chains))
		for i, c := range doc.Chains {
			w("### %d. %s — %s\n\n", i+1, mdEsc(c.Title), mdEsc(c.Severity))
			w("%s\n\n", mdEsc(c.Summary))
			if c.Impact != "" {
				w("- **Impact:** %s\n", mdEsc(c.Impact))
			}
			w("- **Host:** `%s` — confidence: %s — chain ID: `%s`\n", mdEsc(c.Host), mdEsc(c.Confidence), mdEsc(c.ID))
			for _, s := range c.Steps {
				w("  - `%s` — %s (`%s`)\n", mdEsc(s.Finding), mdEsc(s.Why), mdEsc(s.Asset))
			}
			if len(c.Remediation) > 0 {
				w("- **Remediation:**\n")
				for _, r := range c.Remediation {
					w("  - %s\n", mdEsc(r))
				}
			}
			w("\n")
		}
	}

	w("## Findings (%d)\n\n", len(doc.Findings))
	if len(doc.Findings) == 0 {
		w("No findings stored.\n")
		return b.String()
	}
	for i, f := range doc.Findings {
		w("### %d. %s on %s\n\n", i+1, mdEsc(f.Template), mdEsc(f.Asset))
		w("| Field | Value |\n|---|---|\n")
		row := func(k, v string) {
			if v != "" {
				w("| %s | %s |\n", k, mdEsc(v))
			}
		}
		row("Fingerprint", "`"+f.Fingerprint+"`")
		row("Severity", f.Severity)
		row("Confidence", f.Confidence)
		row("Status", f.Status)
		row("Class", f.Class)
		row("CWE", strings.Join(f.CWE, ", "))
		row("OWASP", f.OWASP)
		row("Compliance", strings.Join(f.Compliance, ", "))
		if f.CVSS > 0 {
			row("CVSS estimate", strconv.FormatFloat(f.CVSS, 'f', 1, 64))
		}
		row("CVE", f.CVE)
		row("Source", f.Source)
		row("Assignee", f.Assignee)
		if f.DueDate != nil {
			row("Due date", f.DueDate.Format("2006-01-02"))
		}
		if f.Suppressed {
			row("Suppressed", "yes")
		}
		row("First seen", f.FirstSeen.UTC().Format(time.RFC3339))
		row("Last seen", f.LastSeen.UTC().Format(time.RFC3339))
		w("\n")
		if f.Notes != "" {
			w("**Triage notes:** %s\n\n", mdEsc(f.Notes))
		}
		if f.Impact != "" {
			w("**Impact:** %s\n\n", mdEsc(f.Impact))
		}
		if len(f.Evidence) > 0 {
			w("**Evidence:**\n\n")
			for _, e := range f.Evidence {
				w("- %s\n", mdEsc(e))
			}
			w("\n")
		}
		if len(f.Screenshots) > 0 {
			w("**Screenshots:**\n\n")
			for _, s := range f.Screenshots {
				w("- `%s`\n", mdEsc(s))
			}
			w("\n")
		}
		if len(f.Verification) > 0 {
			w("**Verification:**\n\n")
			for _, v := range f.Verification {
				w("- %s\n", mdEsc(v))
			}
			w("\n")
		}
		if f.Reproduction != "" {
			w("**Reproduction:**\n\n```sh\n%s\n```\n\n", f.Reproduction)
		}
		if f.Remediation != "" {
			w("**Remediation:** %s\n\n", mdEsc(f.Remediation))
		}
		if len(f.References) > 0 {
			w("**References:**\n\n")
			for _, r := range f.References {
				w("- %s\n", r)
			}
			w("\n")
		}
	}
	return b.String()
}

// RenderHTML renders a standalone HTML report with escaped content.
func RenderHTML(doc Document) string {
	esc := html.EscapeString
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fal-X findings</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1d2433;line-height:1.45}
h1,h2,h3{line-height:1.2} table{border-collapse:collapse;width:100%%;margin:.75rem 0;font-size:.92rem}
th,td{border:1px solid #d9dee7;padding:.4rem .55rem;text-align:left;vertical-align:top}
th{background:#f3f5f9} code,pre{background:#f3f5f9;border-radius:4px;padding:.1rem .25rem}
pre{padding:.7rem;overflow:auto} .finding{border:1px solid #d9dee7;border-radius:8px;padding:1rem;margin:1rem 0}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:4px;background:#eef3fb;border:1px solid #cbd7ea;font-size:.82rem}
.sev-critical{color:#8b0000;font-weight:700}.sev-high{color:#b42318;font-weight:700}.sev-medium{color:#a15c00;font-weight:700}
.muted{color:#667085}
</style></head><body>`)
	w("<h1>Fal-X findings report</h1>")
	w(`<p class="muted">Generated %s &middot; %d findings (%d open) &middot; %d attack chains</p>`,
		esc(doc.Generated.Format(time.RFC3339)), doc.Summary.Total, doc.Summary.Open, doc.Summary.Chains)

	if len(doc.Chains) > 0 {
		w("<h2>Attack chains (%d)</h2>", len(doc.Chains))
		for i, c := range doc.Chains {
			w(`<div class="finding"><h3>%d. %s <span class="badge">%s</span></h3>`, i+1, esc(c.Title), esc(c.Severity))
			w("<p>%s</p>", esc(c.Summary))
			if c.Impact != "" {
				w("<p><strong>Impact:</strong> %s</p>", esc(c.Impact))
			}
			w(`<p class="muted">Host: %s &middot; Confidence: %s &middot; Chain ID: %s</p>`, esc(c.Host), esc(c.Confidence), esc(c.ID))
			w("<ul>")
			for _, s := range c.Steps {
				w("<li><code>%s</code> &mdash; %s <span class=\"muted\">(%s)</span></li>", esc(s.Finding), esc(s.Why), esc(s.Asset))
			}
			w("</ul>")
			if len(c.Remediation) > 0 {
				w("<p><strong>Remediation:</strong></p><ul>")
				for _, r := range c.Remediation {
					w("<li>%s</li>", esc(r))
				}
				w("</ul>")
			}
			w("</div>")
		}
	}

	w("<h2>Findings (%d)</h2>", len(doc.Findings))
	if len(doc.Findings) == 0 {
		w("<p>No findings stored.</p>")
	} else {
		w("<table><thead><tr><th>#</th><th>Severity</th><th>Confidence</th><th>Status</th><th>Asset</th><th>Finding</th><th>Class</th><th>CWE</th><th>OWASP</th></tr></thead><tbody>")
		for i, f := range doc.Findings {
			w(`<tr><td>%d</td><td class="sev-%s">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				i+1, esc(strings.ToLower(f.Severity)), esc(f.Severity), esc(f.Confidence), esc(f.Status),
				esc(f.Asset), esc(f.Template), esc(f.Class), esc(strings.Join(f.CWE, ", ")), esc(f.OWASP))
		}
		w("</tbody></table>")
		for i, f := range doc.Findings {
			w(`<div class="finding"><h3>%d. %s on %s <span class="badge">%s</span></h3>`, i+1, esc(f.Template), esc(f.Asset), esc(f.Severity))
			w(`<p class="muted">Fingerprint: <code>%s</code> &middot; Status: %s &middot; Confidence: %s &middot; Class: %s</p>`,
				esc(f.Fingerprint), esc(f.Status), esc(f.Confidence), esc(f.Class))
			if len(f.Compliance) > 0 {
				w(`<p><strong>Compliance mapping:</strong> %s</p>`, esc(strings.Join(f.Compliance, ", ")))
			}
			if f.Notes != "" {
				w("<p><strong>Triage notes:</strong> %s</p>", esc(f.Notes))
			}
			if f.Impact != "" {
				w("<p><strong>Impact:</strong> %s</p>", esc(f.Impact))
			}
			if len(f.Evidence) > 0 {
				w("<p><strong>Evidence:</strong></p><ul>")
				for _, e := range f.Evidence {
					w("<li>%s</li>", esc(e))
				}
				w("</ul>")
			}
			if len(f.Screenshots) > 0 {
				w("<p><strong>Screenshots:</strong> %s</p>", esc(strings.Join(f.Screenshots, ", ")))
			}
			if f.Reproduction != "" {
				w("<p><strong>Reproduction:</strong></p><pre>%s</pre>", esc(f.Reproduction))
			}
			if f.Remediation != "" {
				w("<p><strong>Remediation:</strong> %s</p>", esc(f.Remediation))
			}
			if len(f.References) > 0 {
				w("<p><strong>References:</strong> ")
				for j, r := range f.References {
					if j > 0 {
						w(" &middot; ")
					}
					w(`<a href="%s">%s</a>`, esc(r), esc(r))
				}
				w("</p>")
			}
			w("</div>")
		}
	}
	w("</body></html>")
	return b.String()
}

// RenderCSV renders a flat ticket/spreadsheet-friendly CSV.
func RenderCSV(doc Document) ([]byte, error) {
	var b strings.Builder
	cw := csv.NewWriter(&b)
	header := []string{"fingerprint", "severity", "confidence", "status", "asset", "class", "template", "cwe", "owasp", "compliance", "cvss", "cve", "source", "assignee", "notes", "due_date", "suppressed", "impact", "remediation", "evidence", "reproduction"}
	if err := cw.Write(header); err != nil {
		return nil, err
	}
	for _, f := range doc.Findings {
		due := ""
		if f.DueDate != nil {
			due = f.DueDate.Format("2006-01-02")
		}
		row := []string{
			f.Fingerprint, f.Severity, f.Confidence, f.Status, f.Asset, f.Class, f.Template,
			strings.Join(f.CWE, " "), f.OWASP, strings.Join(f.Compliance, " "), "", f.CVE, f.Source, f.Assignee, f.Notes, due,
			strconv.FormatBool(f.Suppressed), f.Impact, f.Remediation,
			strings.Join(f.Evidence, " | "), f.Reproduction,
		}
		if f.CVSS > 0 {
			row[10] = strconv.FormatFloat(f.CVSS, 'f', 1, 64)
		}
		if err := cw.Write(row); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return []byte(b.String()), cw.Error()
}

// Ticket is a ticket-ready representation for GitHub/Jira/webhook exports.
type Ticket struct {
	Fingerprint string   `json:"fingerprint"`
	Title       string   `json:"title"`
	Body        string   `json:"body"`
	Labels      []string `json:"labels,omitempty"`
	Severity    string   `json:"severity"`
	Asset       string   `json:"asset"`
	Status      string   `json:"status"`
}

// TicketFor builds a ticket-ready issue for one finding.
func TicketFor(f Finding) Ticket {
	tmpl := f.Template
	if tmpl == "" {
		tmpl = f.Value
	}
	if tmpl == "" {
		tmpl = f.Class
	}
	title := fmt.Sprintf("[Fal-X][%s] %s on %s", strings.ToUpper(f.Severity), tmpl, f.Asset)
	labels := []string{"security", "fal-x"}
	if f.Severity != "" {
		labels = append(labels, "severity:"+strings.ToLower(f.Severity))
	}
	if f.Class != "" {
		labels = append(labels, "class:"+f.Class)
	}
	body := RenderMarkdown(Document{
		Generated: time.Now().UTC(), Findings: []Finding{f},
		Summary: Summary{Total: 1, ByStatus: map[string]int{f.Status: 1}, BySeverity: map[string]int{}, ByConfidence: map[string]int{}},
	})
	return Ticket{Fingerprint: f.Fingerprint, Title: title, Body: body, Labels: labels, Severity: f.Severity, Asset: f.Asset, Status: f.Status}
}

func mdEsc(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
