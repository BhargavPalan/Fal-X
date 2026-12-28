package findings

import "strings"

// complianceFor maps a normalized finding to the control families buyers and
// auditors commonly ask about. The mapping is indicative, not certification
// advice, and intentionally conservative.
func complianceFor(class, owasp string, cwe []string) []string {
	set := map[string]bool{}
	add := func(tags ...string) {
		for _, t := range tags {
			if t != "" {
				set[t] = true
			}
		}
	}
	class = strings.ToLower(class)
	for _, c := range cwe {
		switch c {
		case "CWE-89", "CWE-78", "CWE-79", "CWE-94", "CWE-917", "CWE-90", "CWE-643", "CWE-943":
			add("PCI DSS 6.5.1", "SOC 2 CC7.1", "ISO 27001 A.8.28")
		case "CWE-352", "CWE-601", "CWE-639", "CWE-862", "CWE-863", "CWE-284", "CWE-285", "CWE-915":
			add("PCI DSS 6.5.8", "SOC 2 CC6.1", "ISO 27001 A.8.3")
		case "CWE-327", "CWE-326", "CWE-319", "CWE-295", "CWE-347", "CWE-321":
			add("PCI DSS 6.5.4", "SOC 2 CC6.7", "ISO 27001 A.8.24")
		case "CWE-200", "CWE-201", "CWE-359", "CWE-538", "CWE-530":
			add("PCI DSS 6.5.3", "SOC 2 CC6.1", "ISO 27001 A.5.33")
		case "CWE-798", "CWE-259":
			add("PCI DSS 8.3.2", "SOC 2 CC6.1", "ISO 27001 A.5.17")
		}
	}
	if strings.HasPrefix(owasp, "API") {
		add("OWASP API Security Top 10", "SOC 2 CC6.1")
	}
	if class != "" && len(set) == 0 {
		add("SOC 2 CC7.1")
	}
	// Stable order for deterministic output.
	order := []string{}
	for _, t := range []string{
		"PCI DSS 6.5.1", "PCI DSS 6.5.3", "PCI DSS 6.5.4", "PCI DSS 6.5.8", "PCI DSS 8.3.2",
		"SOC 2 CC6.1", "SOC 2 CC6.7", "SOC 2 CC7.1", "ISO 27001 A.5.17", "ISO 27001 A.5.33",
		"ISO 27001 A.8.3", "ISO 27001 A.8.24", "ISO 27001 A.8.28", "OWASP API Security Top 10",
	} {
		if set[t] {
			order = append(order, t)
		}
	}
	return order
}
