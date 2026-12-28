package findings

import (
	"fmt"
	"strings"
	"time"
)

// RenderPDF writes a compact paginated PDF report using the built-in Helvetica
// font. It intentionally avoids external dependencies so export works anywhere
// the scanner runs.
func RenderPDF(doc Document) []byte {
	lines := pdfLines(doc)
	const perPage = 52
	type page struct{ lines []string }
	var pages []page
	for i := 0; i < len(lines); i += perPage {
		end := i + perPage
		if end > len(lines) {
			end = len(lines)
		}
		pages = append(pages, page{lines: lines[i:end]})
	}
	if len(pages) == 0 {
		pages = []page{{}}
	}

	type obj struct{ body string }
	objs := []obj{}
	objs = append(objs, obj{""}) // 1: catalog
	objs = append(objs, obj{""}) // 2: pages
	objs = append(objs, obj{"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"})
	fontObj := 3
	pageObjStart := len(objs) + 1
	var pageRefs []string
	for i := range pages {
		pageRefs = append(pageRefs, fmt.Sprintf("%d 0 R", pageObjStart+i*2))
	}
	objs[1].body = "<< /Type /Pages /Kids [" + strings.Join(pageRefs, " ") + "] /Count " + fmt.Sprint(len(pages)) + " >>"
	objs[0].body = "<< /Type /Catalog /Pages 2 0 R >>"
	for _, p := range pages {
		contentObj := pageObjStart + len(objs) - 2
		pageObjStart += 0 // keep pageObjStart stable; ids computed below
		contentID := contentObj
		stream := "BT /F1 9 Tf 42 770 Td 12 TL\n"
		for _, line := range p.lines {
			stream += "(" + pdfEscape(line) + ") Tj T*\n"
		}
		stream += "ET"
		objs = append(objs, obj{fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", fontObj, contentID)})
		objs = append(objs, obj{fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream)})
	}

	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i := range objs {
		offsets[i+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, objs[i].body)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return []byte(b.String())
}

func pdfLines(doc Document) []string {
	var lines []string
	lines = append(lines,
		"Fal-X findings report",
		"Generated: "+doc.Generated.Format(time.RFC3339),
		fmt.Sprintf("Findings: %d (%d open)  Attack chains: %d", doc.Summary.Total, doc.Summary.Open, doc.Summary.Chains),
		"")
	for i, f := range doc.Findings {
		lines = append(lines, fmt.Sprintf("%d. [%s/%s] %s on %s", i+1, strings.ToUpper(f.Severity), strings.ToUpper(f.Confidence), f.Template, f.Asset))
		lines = append(lines, fmt.Sprintf("    Class: %s  CWE: %s  OWASP: %s  Status: %s", f.Class, strings.Join(f.CWE, ","), f.OWASP, f.Status))
		if len(f.Compliance) > 0 {
			lines = append(lines, "    Compliance: "+strings.Join(f.Compliance, ", "))
		}
		if f.Impact != "" {
			lines = append(lines, wrapPDF("    Impact: "+f.Impact, 105)...)
		}
		if f.Remediation != "" {
			lines = append(lines, wrapPDF("    Remediation: "+f.Remediation, 105)...)
		}
		if len(f.Evidence) > 0 {
			lines = append(lines, wrapPDF("    Evidence: "+strings.Join(f.Evidence, " | "), 105)...)
		}
		if f.Reproduction != "" {
			lines = append(lines, wrapPDF("    Reproduce: "+f.Reproduction, 105)...)
		}
		lines = append(lines, "")
	}
	return lines
}

func wrapPDF(s string, width int) []string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	var out []string
	for len(s) > width {
		cut := strings.LastIndex(s[:width], " ")
		if cut < width/2 {
			cut = width
		}
		out = append(out, s[:cut])
		s = strings.TrimSpace(s[cut:])
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `(`, `\(`)
	s = strings.ReplaceAll(s, `)`, `\)`)
	s = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '?'
		}
		return r
	}, s)
	return s
}
