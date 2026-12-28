package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

type importedFinding struct {
	Asset      string
	AssetType  graph.EntityType
	Value      string
	Severity   string
	Source     string
	Evidence   string
	Reproduce  string
	Confidence float64
	ExtraFacts map[string]string
}

func runImport(ctx context.Context, args []string) error {
	fs := flagSet("import")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	format := fs.String("format", "", "input format: nuclei-json, nmap-xml, burp-xml or zap-xml")
	file := fs.String("file", "", "input file (default standard input)")
	if err := parseFlags(fs, "fal-x import --format nuclei-json|nmap-xml|burp-xml|zap-xml [--file file] [--org slug]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("import takes no positional arguments")
	}
	switch strings.ToLower(*format) {
	case "nuclei-json", "nmap-xml", "burp-xml", "zap-xml":
	default:
		return logging.Usagef("--format must be nuclei-json, nmap-xml, burp-xml or zap-xml")
	}
	var in io.Reader = os.Stdin
	if *file != "" {
		f, err := os.Open(*file) //nolint:gosec // operator supplied import file
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		defer f.Close()
		in = f
	}
	db, scoped, err := openFindingsScope(ctx, *dsn, *org)
	if err != nil {
		return err
	}
	defer db.Close()
	count := 0
	err = scoped.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		switch strings.ToLower(*format) {
		case "nuclei-json":
			count, err = importNuclei(ctx, tx, in)
		case "nmap-xml":
			count, err = importNmap(ctx, tx, in)
		case "burp-xml":
			count, err = importBurp(ctx, tx, in)
		case "zap-xml":
			count, err = importZAP(ctx, tx, in)
		}
		return err
	})
	if err != nil {
		return logging.Runtimef("import: %v", err)
	}
	logging.Ok("imported %d finding(s)/item(s) from %s", count, *format)
	return nil
}

func importEntityForTarget(raw string) (graph.EntityType, string) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return graph.TypeURL, raw
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return graph.TypeService, raw
	}
	if strings.Contains(raw, ":") && !strings.Contains(raw, "/") {
		return graph.TypeService, raw
	}
	return graph.TypeHost, strings.ToLower(strings.TrimSuffix(raw, "."))
}

func storeImportedFinding(ctx context.Context, tx *sql.Tx, in importedFinding) error {
	asset := strings.TrimSpace(in.Asset)
	if asset == "" || strings.TrimSpace(in.Value) == "" {
		return nil
	}
	t := in.AssetType
	if t == "" {
		t, asset = importEntityForTarget(asset)
	}
	var orgID int64
	if err := tx.QueryRowContext(ctx, "SELECT current_org_id()").Scan(&orgID); err != nil {
		return err
	}
	ref, err := graph.Resolve(ctx, tx, orgID, t, asset, asset, 0)
	if err != nil {
		return err
	}
	if err := graph.AddFact(ctx, tx, ref, "finding", in.Value, in.Source, false, in.Confidence, 0); err != nil {
		return err
	}
	if in.Evidence != "" {
		if err := graph.AddFact(ctx, tx, ref, "evidence", in.Value+" | "+in.Evidence, in.Source, false, in.Confidence, 0); err != nil {
			return err
		}
	}
	if in.Reproduce != "" {
		if err := graph.AddFact(ctx, tx, ref, "reproduction", in.Value+" | "+in.Reproduce, in.Source, false, in.Confidence, 0); err != nil {
			return err
		}
	}
	raw, _ := json.Marshal(map[string]string{
		"finding": in.Value, "evidence": in.Evidence, "reproduction": in.Reproduce,
		"source": in.Source, "recorded_at": "import",
	})
	if err := graph.AddFact(ctx, tx, ref, "evidence_json", string(raw), in.Source, false, in.Confidence, 0); err != nil {
		return err
	}
	for k, v := range in.ExtraFacts {
		if k == "" || v == "" {
			continue
		}
		if err := graph.AddFact(ctx, tx, ref, k, v, in.Source, false, in.Confidence, 0); err != nil {
			return err
		}
	}
	return nil
}

type nucleiRecord struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	Type       string `json:"type"`
	Info       struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Remediation    string   `json:"remediation"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVEID []string `json:"cve-id"`
			CWEID []string `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	ExtractedResults []string `json:"extracted-results"`
	MatcherName      string   `json:"matcher-name"`
}

func importNuclei(ctx context.Context, tx *sql.Tx, r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	count := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec nucleiRecord
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		target := rec.MatchedAt
		if target == "" {
			target = rec.Host
		}
		if target == "" || rec.TemplateID == "" {
			continue
		}
		sev := strings.ToLower(rec.Info.Severity)
		switch sev {
		case "critical", "high", "medium", "low", "info":
		default:
			sev = "unknown"
		}
		label := rec.TemplateID
		cve := strings.Join(rec.Info.Classification.CVEID, ",")
		if len(rec.Info.Classification.CVEID) > 0 {
			label = rec.Info.Classification.CVEID[0]
		}
		value := sev + " " + label
		evidence := rec.Info.Name
		if len(rec.ExtractedResults) > 0 {
			evidence += " | extracted: " + strings.Join(rec.ExtractedResults, ", ")
		}
		repro := "nuclei -u '" + target + "' -id '" + rec.TemplateID + "'"
		extra := map[string]string{}
		if cve != "" {
			extra["cve"] = cve
		}
		meta, _ := json.Marshal(map[string]any{
			"cwe": rec.Info.Classification.CWEID, "impact": rec.Info.Description,
			"remediation": rec.Info.Remediation,
		})
		extra["custom_meta"] = value + " | " + string(meta)
		if err := storeImportedFinding(ctx, tx, importedFinding{
			Asset: target, Value: value, Severity: sev, Source: "import/nuclei",
			Evidence: evidence, Reproduce: repro, Confidence: 0.8, ExtraFacts: extra,
		}); err != nil {
			return count, err
		}
		count++
	}
	return count, sc.Err()
}

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []struct {
			PortID   int    `xml:"portid,attr"`
			Protocol string `xml:"protocol,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
			} `xml:"service"`
			Scripts []struct {
				ID     string `xml:"id,attr"`
				Output string `xml:"output,attr"`
			} `xml:"script"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func importNmap(ctx context.Context, tx *sql.Tx, r io.Reader) (int, error) {
	var run nmapRun
	if err := xml.NewDecoder(io.LimitReader(r, 16<<20)).Decode(&run); err != nil {
		return 0, err
	}
	count := 0
	for _, h := range run.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				ip = a.Addr
				break
			}
		}
		if ip == "" {
			continue
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			service := net.JoinHostPort(ip, fmt.Sprint(p.PortID))
			svc := p.Service.Name
			if p.Service.Product != "" {
				svc += " " + p.Service.Product
			}
			if err := storeImportedFinding(ctx, tx, importedFinding{
				Asset: service, AssetType: graph.TypeService,
				Value:    "info open-port " + fmt.Sprint(p.PortID) + "/" + p.Protocol,
				Severity: "info", Source: "import/nmap", Evidence: svc, Confidence: 0.7,
			}); err != nil {
				return count, err
			}
			count++
			for _, script := range p.Scripts {
				lower := strings.ToLower(script.ID + " " + script.Output)
				if !strings.Contains(lower, "vuln") && !strings.Contains(lower, "cve-") && !strings.Contains(lower, "exploit") {
					continue
				}
				value := "medium nmap-" + script.ID
				if err := storeImportedFinding(ctx, tx, importedFinding{
					Asset: service, AssetType: graph.TypeService, Value: value,
					Severity: "medium", Source: "import/nmap", Evidence: script.Output,
					Reproduce:  "nmap -sV --script " + script.ID + " -p " + fmt.Sprint(p.PortID) + " " + ip,
					Confidence: 0.6,
				}); err != nil {
					return count, err
				}
				count++
			}
		}
	}
	return count, nil
}

type burpIssues struct {
	Issues []struct {
		Name       string `xml:"name"`
		Host       string `xml:"host"`
		Path       string `xml:"path"`
		Location   string `xml:"location"`
		Severity   string `xml:"severity"`
		Confidence string `xml:"confidence"`
		Detail     string `xml:"issueDetail"`
		Background string `xml:"issueBackground"`
		Remedy     string `xml:"remediationBackground"`
	} `xml:"issue"`
}

func importBurp(ctx context.Context, tx *sql.Tx, r io.Reader) (int, error) {
	var doc burpIssues
	if err := xml.NewDecoder(io.LimitReader(r, 16<<20)).Decode(&doc); err != nil {
		return 0, err
	}
	count := 0
	for _, issue := range doc.Issues {
		target := issue.Location
		if target == "" {
			target = strings.TrimRight(issue.Host, "/") + "/" + strings.TrimLeft(issue.Path, "/")
		}
		sev := strings.ToLower(strings.TrimSpace(issue.Severity))
		switch sev {
		case "high", "medium", "low", "info", "informational":
			if sev == "informational" {
				sev = "info"
			}
		default:
			sev = "unknown"
		}
		value := sev + " burp-" + strings.ReplaceAll(strings.ToLower(issue.Name), " ", "-")
		evidence := issue.Detail
		if evidence == "" {
			evidence = issue.Background
		}
		if err := storeImportedFinding(ctx, tx, importedFinding{
			Asset: target, Value: value, Severity: sev, Source: "import/burp",
			Evidence: evidence, Reproduce: "# Review the Burp issue at " + target,
			Confidence: burpConfidence(issue.Confidence),
			ExtraFacts: map[string]string{"custom_meta": value + " | " + string(mustJSON(map[string]string{"remediation": issue.Remedy}))},
		}); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func burpConfidence(s string) float64 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "certain":
		return 0.95
	case "firm":
		return 0.8
	case "tentative":
		return 0.55
	}
	return 0.6
}

type zapReport struct {
	Sites []struct {
		Alerts []struct {
			Name       string `xml:"name"`
			RiskDesc   string `xml:"riskdesc"`
			Confidence string `xml:"confidence"`
			URI        string `xml:"uri"`
			Desc       string `xml:"desc"`
			Solution   string `xml:"solution"`
		} `xml:"alerts>alertitem"`
	} `xml:"site"`
}

func importZAP(ctx context.Context, tx *sql.Tx, r io.Reader) (int, error) {
	var doc zapReport
	if err := xml.NewDecoder(io.LimitReader(r, 16<<20)).Decode(&doc); err != nil {
		return 0, err
	}
	count := 0
	for _, site := range doc.Sites {
		for _, alert := range site.Alerts {
			sev := "unknown"
			lower := strings.ToLower(alert.RiskDesc)
			switch {
			case strings.HasPrefix(lower, "high"):
				sev = "high"
			case strings.HasPrefix(lower, "medium"):
				sev = "medium"
			case strings.HasPrefix(lower, "low"):
				sev = "low"
			case strings.HasPrefix(lower, "informational"):
				sev = "info"
			}
			value := sev + " zap-" + strings.ReplaceAll(strings.ToLower(alert.Name), " ", "-")
			if err := storeImportedFinding(ctx, tx, importedFinding{
				Asset: alert.URI, Value: value, Severity: sev, Source: "import/zap",
				Evidence: alert.Desc, Reproduce: "# Replay the ZAP alert request from the report for " + alert.URI,
				Confidence: 0.75, ExtraFacts: map[string]string{"custom_meta": value + " | " + string(mustJSON(map[string]string{"remediation": alert.Solution}))},
			}); err != nil {
				return count, err
			}
			count++
		}
	}
	return count, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
