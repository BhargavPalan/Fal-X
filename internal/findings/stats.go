package findings

// Stats summarises finding counts for dashboards and reports.
type Stats struct {
	Total        int            `json:"total"`
	Open         int            `json:"open"`
	Suppressed   int            `json:"suppressed"`
	ByStatus     map[string]int `json:"by_status"`
	BySeverity   map[string]int `json:"by_severity"`
	ByConfidence map[string]int `json:"by_confidence"`
	ByClass      map[string]int `json:"by_class"`
	BySource     map[string]int `json:"by_source"`
	Chains       int            `json:"chains"`
	ByChainSev   map[string]int `json:"chains_by_severity"`
}

// ComputeStats aggregates findings and chains into dashboard counts.
func ComputeStats(all []Finding, chains []Chain) Stats {
	s := Stats{
		Total: len(all), Chains: len(chains),
		ByStatus: map[string]int{}, BySeverity: map[string]int{},
		ByConfidence: map[string]int{}, ByClass: map[string]int{},
		BySource: map[string]int{}, ByChainSev: map[string]int{},
	}
	for _, f := range all {
		st := f.Status
		if st == "" {
			st = StatusOpen
		}
		if st == StatusOpen {
			s.Open++
		}
		if f.Suppressed {
			s.Suppressed++
		}
		s.ByStatus[st]++
		s.BySeverity[f.Severity]++
		s.ByConfidence[f.Confidence]++
		s.ByClass[f.Class]++
		s.BySource[f.Source]++
	}
	for _, c := range chains {
		s.ByChainSev[c.Severity]++
	}
	return s
}
