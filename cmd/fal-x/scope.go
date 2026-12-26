package main

import (
	"os"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/scope"
)

// multiFlag is a repeatable string flag. Each occurrence is appended; values may
// also be comma-separated.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// buildScope turns --scope values and an optional scope file into a Policy.
func buildScope(values []string, file string) (*scope.Policy, error) {
	entries := append([]string(nil), values...)
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, logging.Usagef("cannot read scope file: %v", err)
		}
		entries = append(entries, string(b))
	}
	p, err := scope.Parse(entries)
	if err != nil {
		return nil, logging.Usagef("%v", err)
	}
	return p, nil
}

// scopeSeeds keeps the seeds inside policy. A policy entry for a domain permits
// the domain, its subdomains and URLs on them; an IP or CIDR permits that address
// space. When a policy is active and drops every seed, the run is refused rather
// than silently doing nothing.
func scopeSeeds(p *scope.Policy, seeds []graph.Seed) ([]graph.Seed, error) {
	if p.Empty() {
		return seeds, nil
	}
	var out []graph.Seed
	for _, s := range seeds {
		if p.Allows(s.Type, s.Key) {
			out = append(out, s)
			continue
		}
		logging.Warn("scope: dropping out-of-scope seed %s %s", s.Type, s.Key)
	}
	if len(out) == 0 {
		return nil, logging.Usagef("no seed is inside the configured scope")
	}
	return out, nil
}
