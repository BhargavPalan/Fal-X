package main

import (
	"net/url"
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

// deriveTargetScope builds a policy from the target seeds themselves, so a full
// scan works from just a target with no separate --scope flag. URL seeds
// contribute their hostname, host/domain seeds their name, and IP/netblock seeds
// their address; an ASN seed cannot be expressed and is ignored.
func deriveTargetScope(seeds []graph.Seed) (*scope.Policy, error) {
	var entries []string
	seen := map[string]bool{}
	add := func(entry string) {
		entry = strings.TrimSpace(entry)
		if entry != "" && !seen[entry] {
			seen[entry] = true
			entries = append(entries, entry)
		}
	}
	for _, s := range seeds {
		switch s.Type {
		case graph.TypeURL:
			if u, err := url.Parse(s.Key); err == nil {
				add(u.Hostname())
			}
		case graph.TypeHost, graph.TypeDomain:
			add(s.Key)
		case graph.TypeIP, graph.TypeNetblock:
			add(s.Key)
		}
	}
	if len(entries) == 0 {
		return nil, logging.Usagef("full mode needs at least one host, domain, URL or IP target")
	}
	return scope.Parse(entries)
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
