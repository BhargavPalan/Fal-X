package pdtools

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// Nuclei wraps ProjectDiscovery's nuclei, a template-driven scanner for CVEs,
// exposures, misconfigurations and takeovers. It is heavy and active, so it runs only
// in full mode and only when the binary is installed.
type Nuclei struct {
	Runner   Runner
	Severity string // comma-separated severities to run

	mu   sync.Mutex
	seen map[string]bool // scheme://host already scanned in this run
}

// NewNuclei returns a nuclei adapter running medium and above by default.
func NewNuclei() *Nuclei {
	return &Nuclei{Runner: defaultRunner, Severity: "medium,high,critical"}
}

// Capability marks it heavy and active, consuming a URL and producing findings.
func (n *Nuclei) Capability() sources.Capability {
	return sources.Capability{
		Name:     "pdtools/nuclei",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding, graph.TypeTechnology},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available reports whether nuclei is on PATH.
func (n *Nuclei) Available(sources.Env) bool { return available("nuclei") }

// flexStrings accepts either a JSON string (nuclei sometimes joins tags or CVE
// ids with commas) or a JSON array of strings.
type flexStrings []string

func (f *flexStrings) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '[' {
		var arr []string
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		*f = arr
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				*f = append(*f, part)
			}
		}
		return nil
	}
	return nil
}

// nucleiLine is the subset of nuclei's JSONL output the adapter reads.
type nucleiLine struct {
	TemplateID       string      `json:"template-id"`
	TemplatePath     string      `json:"template-path"`
	MatcherName      string      `json:"matcher-name"`
	MatchedAt        string      `json:"matched-at"`
	Type             string      `json:"type"`
	ExtractedResults flexStrings `json:"extracted-results"`
	Host             string      `json:"host"`
	Info             struct {
		Name           string      `json:"name"`
		Severity       string      `json:"severity"`
		Description    string      `json:"description"`
		Tags           flexStrings `json:"tags"`
		Reference      flexStrings `json:"reference"`
		Classification struct {
			CVEID          flexStrings `json:"cve-id"`
			CWEID          flexStrings `json:"cwe-id"`
			CVSSScore      float64     `json:"cvss-score"`
			CVSSMetrics    string      `json:"cvss-metrics"`
			EPSSScore      float64     `json:"epss-score"`
			EPSSPercentile float64     `json:"epss-percentile"`
		} `json:"classification"`
	} `json:"info"`
}

// Collect runs nuclei against the URL, records each match as a finding on the URL
// and attaches the template's metadata to a finding entity in the graph.
func (n *Nuclei) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	if !safeArg(in.Key) || sources.IsStaticAssetURL(in.Key) {
		return nil
	}
	// Nuclei scans a whole host's templates from one target URL. Page URLs on the
	// same host would otherwise each re-run the entire template set, so scan the
	// origin once per run and keep only the first (root-most) target seen.
	u, err := url.Parse(in.Key)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil //nolint:nilerr // non-HTTP entities are not nuclei targets
	}
	target := u.Scheme + "://" + u.Host
	n.mu.Lock()
	if n.seen == nil {
		n.seen = map[string]bool{}
	}
	if n.seen[target] {
		n.mu.Unlock()
		return nil
	}
	n.seen[target] = true
	n.mu.Unlock()

	env := sources.EnvFromContext(ctx)
	sev := n.Severity
	if env.NucleiSeverity != "" {
		sev = env.NucleiSeverity
	}
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := []string{"-silent", "-jsonl", "-nc", "-ni", "-duc", "-timeout", "10", "-retries", "1", "-u", target, "-severity", sev}
	if tags := strings.TrimSpace(env.NucleiTags); tags != "" {
		args = append(args, "-tags", tags)
	}
	for _, tpl := range env.NucleiTemplates {
		for _, part := range strings.Split(tpl, ",") {
			if part = strings.TrimSpace(part); part != "" {
				args = append(args, "-t", resolveTemplatePath(part))
			}
		}
	}
	args = append(args, authArgs(ctx)...)
	out, err := n.Runner.Run(ctx, "nuclei", args, nil)
	if err != nil {
		return err
	}
	self := sink.Entity(graph.TypeURL, in.Key, in.Key)
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r nucleiLine
		if json.Unmarshal([]byte(line), &r) != nil || r.TemplateID == "" {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(r.Info.Severity))
		if sev == "" || sev == "info" || sev == "unknown" {
			sev = "low"
		}
		// The finding value is "<severity> <template>[:matcher] [name]", which the
		// prioritiser parses for its severity and any CVE the template id names.
		template := r.TemplateID
		if r.MatcherName != "" {
			template += ":" + r.MatcherName
		}
		value := sev + " " + template
		if r.Info.Name != "" {
			value += " " + r.Info.Name
		}
		sink.Fact(self, "finding", value, 0.9)
		ingestTemplate(sink, self, template, sev, r)
	}
	return nil
}

// resolveTemplatePath accepts a template path relative to the current directory
// or to the standard nuclei-templates home directory, and returns an absolute
// path when either exists so relative names like http/exposures work from any
// working directory.
func resolveTemplatePath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if _, err := os.Stat(p); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, "nuclei-templates", p)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return p
}

// ingestTemplate records the template metadata as facts on a finding entity and
// links the matched asset to it, so tag, CVE, CWE, CVSS, reference and extracted
// evidence survive in the graph rather than only in the one-line finding value.
func ingestTemplate(sink sources.Sink, asset graph.Ref, template, sev string, r nucleiLine) {
	f := sink.Entity(graph.TypeFinding, template, r.Info.Name)
	sink.Edge(asset, f, graph.RelHasFinding, 0.9)
	sink.Fact(f, "template", r.TemplateID, 1.0)
	if r.MatcherName != "" {
		sink.Fact(f, "matcher", r.MatcherName, 0.9)
	}
	sink.Fact(f, "severity", sev, 1.0)
	if r.Info.Name != "" {
		sink.Fact(f, "name", r.Info.Name, 0.9)
	}
	if r.Info.Description != "" {
		sink.Fact(f, "description", r.Info.Description, 0.8)
	}
	if r.TemplatePath != "" {
		sink.Fact(f, "template_path", r.TemplatePath, 0.9)
	}
	if r.Type != "" {
		sink.Fact(f, "type", r.Type, 0.9)
	}
	if r.MatchedAt != "" {
		sink.Fact(f, "matched_at", r.MatchedAt, 0.9)
	}
	for _, tag := range r.Info.Tags {
		if tag = strings.TrimSpace(tag); tag != "" {
			sink.Fact(f, "tag", tag, 0.9)
		}
	}
	for _, ref := range r.Info.Reference {
		if ref = strings.TrimSpace(ref); ref != "" {
			sink.Fact(f, "reference", ref, 0.8)
		}
	}
	for _, cve := range r.Info.Classification.CVEID {
		if cve = strings.TrimSpace(cve); cve != "" {
			sink.Fact(f, "cve", cve, 0.9)
		}
	}
	for _, cwe := range r.Info.Classification.CWEID {
		if cwe = strings.TrimSpace(cwe); cwe != "" {
			sink.Fact(f, "cwe", cwe, 0.8)
		}
	}
	if s := r.Info.Classification.CVSSScore; s > 0 {
		sink.Fact(f, "cvss_score", strconv.FormatFloat(s, 'f', -1, 64), 0.9)
	}
	if m := r.Info.Classification.CVSSMetrics; m != "" {
		sink.Fact(f, "cvss_metrics", m, 0.8)
	}
	if s := r.Info.Classification.EPSSScore; s > 0 {
		sink.Fact(f, "epss_score", strconv.FormatFloat(s, 'f', -1, 64), 0.8)
		sink.Fact(f, "epss_percentile", strconv.FormatFloat(r.Info.Classification.EPSSPercentile, 'f', -1, 64), 0.8)
	}
	for _, ex := range r.ExtractedResults {
		if ex = strings.TrimSpace(ex); ex != "" {
			sink.Fact(f, "extracted", ex, 0.9)
		}
	}
}
