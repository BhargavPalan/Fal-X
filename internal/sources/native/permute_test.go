package native

import (
	"context"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestPermuteEmitsOnlyResolvingCandidates(t *testing.T) {
	p := &Permute{
		Resolver: fakeResolver{hosts: map[string][]string{
			"dev.example.com":   {"192.0.2.1"},
			"admin.example.com": {"192.0.2.2"},
			"api.example.com":   {"192.0.2.3"},
		}},
		Tokens: []string{"dev", "admin", "api", "does-not-exist"},
	}
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeDomain, Key: "example.com"}, s); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"dev.example.com", "admin.example.com", "api.example.com"} {
		if !s.hasEntity(graph.TypeHost, h) {
			t.Errorf("expected resolved candidate %q, entities=%+v", h, s.entities)
		}
	}
	if !s.hasEntity(graph.TypeIP, "192.0.2.1") {
		t.Errorf("expected the resolved candidate's address, entities=%+v", s.entities)
	}
	if s.hasEntity(graph.TypeHost, "does-not-exist.example.com") {
		t.Errorf("a non-resolving guess must not reach the graph, entities=%+v", s.entities)
	}
}

func TestPermuteSkipsWildcardZone(t *testing.T) {
	// The wildcard probe resolves, so the zone is a wildcard and no candidates should
	// be generated.
	p := &Permute{
		Resolver: fakeResolver{hosts: map[string][]string{
			wildcardProbe + "example.com": {"192.0.2.1"},
		}},
		Tokens: []string{"dev", "admin"},
	}
	s := &recSink{}
	if err := p.Collect(context.Background(), graph.Entity{Type: graph.TypeDomain, Key: "example.com"}, s); err != nil {
		t.Fatal(err)
	}
	if s.hasEntity(graph.TypeHost, "dev.example.com") {
		t.Errorf("a wildcard zone should produce no candidates, entities=%+v", s.entities)
	}
	if !s.hasFact("wildcard", "true") {
		t.Errorf("expected a wildcard fact, facts=%+v", s.facts)
	}
}
