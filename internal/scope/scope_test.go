package scope

import (
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestPolicyAllowsDomainsAndSubdomains(t *testing.T) {
	p, err := Parse([]string{"Example.COM, *.partner.test\n# comment\n192.0.2.5\n10.0.0.0/24\nhttps://portal.example.org/app"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		t   graph.EntityType
		key string
		ok  bool
	}{
		{graph.TypeDomain, "example.com", true},
		{graph.TypeHost, "www.example.com", true},
		{graph.TypeHost, "deep.www.example.com", true},
		{graph.TypeHost, "notexample.com", false},
		{graph.TypeURL, "https://api.example.com/v1?x=1", true},
		{graph.TypeURL, "https://example.com.evil.test/", false},
		{graph.TypeEmail, "ops@example.com", true},
		{graph.TypeEmail, "ops@example.com.evil.test", false},
		{graph.TypeHost, "sub.partner.test", true},
		{graph.TypeIP, "192.0.2.5", true},
		{graph.TypeIP, "192.0.2.6", false},
		{graph.TypeIP, "10.0.0.42", true},
		{graph.TypeNetblock, "10.0.0.0/25", true},
		{graph.TypeNetblock, "10.0.0.0/16", false},
		{graph.TypeASN, "AS13335", false},
		{graph.TypeURL, "http://10.0.0.9/status", true},
		{graph.TypeHost, "portal.example.org", true},
		{graph.TypeURL, "https://portal.example.org/x", true},
		{graph.TypeCredential, "secret:whatever", true},
	}
	for _, c := range cases {
		if got := p.Allows(c.t, c.key); got != c.ok {
			t.Errorf("Allows(%s, %q) = %v, want %v", c.t, c.key, got, c.ok)
		}
	}
}

func TestEmptyPolicyAllowsEverything(t *testing.T) {
	p, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Empty() || !p.Allows(graph.TypeHost, "anything.test") {
		t.Error("empty policy should allow everything")
	}
	if (*Policy)(nil).Allows(graph.TypeHost, "anything.test") != true {
		t.Error("nil policy should allow everything")
	}
	if !p.Allows(graph.TypeASN, "AS13335") {
		t.Error("an empty policy should allow an ASN seed")
	}
}

func TestParseRejectsMalformedScope(t *testing.T) {
	for _, bad := range []string{"https://", "bad host", "-bad.example.com", "foo/bar"} {
		if _, err := Parse([]string{bad}); err == nil {
			t.Errorf("Parse(%q) succeeded", bad)
		}
	}
}
