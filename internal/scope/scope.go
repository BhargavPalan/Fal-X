// Package scope is the explicit allowlist for what a run may touch. It matches
// hostnames, domains, URLs, email domains, IP addresses and CIDR prefixes; a domain
// entry also covers its subdomains. An empty policy allows everything, preserving
// the seed-only behaviour when no scope is supplied.
package scope

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

type cidrEntry struct{ prefix netip.Prefix }

// Policy is a parsed target scope used to authorize scan destinations.
type Policy struct {
	domains map[string]bool
	ips     map[netip.Addr]bool
	cidrs   []cidrEntry
}

// Parse builds a policy from scope entries. Entries may be passed as separate
// strings or as newline- or comma-separated lists; blank lines and lines starting
// with # are ignored. Each entry is a domain or host (subdomains included), an IP
// address, a CIDR prefix, or a URL whose host is used.
func Parse(entries []string) (*Policy, error) {
	p := &Policy{domains: map[string]bool{}, ips: map[netip.Addr]bool{}}
	for _, chunk := range entries {
		for _, line := range strings.Split(chunk, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, raw := range strings.Split(line, ",") {
				if err := p.add(raw); err != nil {
					return nil, err
				}
			}
		}
	}
	return p, nil
}

func (p *Policy) add(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("scope: invalid URL %q", raw)
		}
		raw = u.Hostname()
	}
	raw = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if raw == "" {
		return fmt.Errorf("scope: empty entry")
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		p.ips[a.Unmap()] = true
		return nil
	}
	if pref, err := netip.ParsePrefix(raw); err == nil {
		p.cidrs = append(p.cidrs, cidrEntry{prefix: pref.Masked()})
		return nil
	}
	raw = strings.TrimPrefix(raw, "*.")
	if !validHost(raw) {
		return fmt.Errorf("scope: invalid domain or host %q", raw)
	}
	p.domains[raw] = true
	return nil
}

func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// Empty reports whether the policy has no entries and therefore allows everything.
func (p *Policy) Empty() bool {
	return p == nil || (len(p.domains) == 0 && len(p.ips) == 0 && len(p.cidrs) == 0)
}

// Allows reports whether an entity of type t with canonical key may be worked.
// Scope controls the network identity types (host, domain, URL, email, IP,
// netblock); other types are derived artefacts and are allowed once their parent
// passed scope.
func (p *Policy) Allows(t graph.EntityType, key string) bool {
	if p.Empty() {
		return true
	}
	switch t {
	case graph.TypeDomain, graph.TypeHost:
		return p.allowsHost(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(key), ".")))
	case graph.TypeURL:
		u, err := url.Parse(strings.TrimSpace(key))
		if err != nil || u.Hostname() == "" {
			return false
		}
		host := strings.ToLower(u.Hostname())
		if p.allowsHost(host) {
			return true
		}
		if a, err := netip.ParseAddr(host); err == nil {
			return p.allowsIP(a.Unmap())
		}
		return false
	case graph.TypeEmail:
		i := strings.LastIndexByte(key, '@')
		if i < 0 || i == len(key)-1 {
			return false
		}
		return p.allowsHost(strings.ToLower(key[i+1:]))
	case graph.TypeIP:
		a, err := netip.ParseAddr(strings.TrimSpace(key))
		if err != nil {
			return false
		}
		return p.allowsIP(a.Unmap())
	case graph.TypeNetblock:
		pref, err := netip.ParsePrefix(strings.TrimSpace(key))
		if err != nil {
			return false
		}
		return p.allowsPrefix(pref.Masked())
	case graph.TypeASN:
		// ASNs expand to arbitrary address space and cannot be expressed by a
		// domain/IP/CIDR allowlist, so they are refused while a scope is active.
		return false
	default:
		return true
	}
}

func (p *Policy) allowsHost(host string) bool {
	if host == "" {
		return false
	}
	for d := range p.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return p.allowsIP(a.Unmap())
	}
	return false
}

func (p *Policy) allowsIP(a netip.Addr) bool {
	if p.ips[a] {
		return true
	}
	for _, c := range p.cidrs {
		if c.prefix.Contains(a) {
			return true
		}
	}
	return false
}

func (p *Policy) allowsPrefix(sub netip.Prefix) bool {
	for _, c := range p.cidrs {
		// The requested prefix must sit entirely inside an allowed prefix.
		if c.prefix.Addr().Is4() == sub.Addr().Is4() && c.prefix.Bits() <= sub.Bits() && c.prefix.Contains(sub.Addr()) {
			return true
		}
	}
	for a := range p.ips {
		if sub.IsSingleIP() && sub.Addr() == a {
			return true
		}
	}
	return false
}
