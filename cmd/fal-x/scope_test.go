package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/scope"
)

func TestBuildScopeUsesFlagsAndFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.txt")
	if err := os.WriteFile(path, []byte("# allowlisted\n10.0.0.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := buildScope([]string{"example.com, partner.test"}, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		t   graph.EntityType
		key string
		ok  bool
	}{
		{graph.TypeHost, "api.example.com", true},
		{graph.TypeHost, "partner.test", true},
		{graph.TypeHost, "evil.test", false},
		{graph.TypeIP, "10.0.0.7", true},
	} {
		if got := p.Allows(tc.t, tc.key); got != tc.ok {
			t.Errorf("Allows(%s, %q) = %v, want %v", tc.t, tc.key, got, tc.ok)
		}
	}
	if _, err := buildScope([]string{"not a scope"}, ""); err == nil {
		t.Error("malformed scope should fail")
	}
	if _, err := buildScope(nil, filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("missing scope file should fail")
	}
}

func TestScopeSeedsDropsOutOfScopeAndRefusesEmpty(t *testing.T) {
	p, err := scope.Parse([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	seeds := []graph.Seed{
		{Type: graph.TypeHost, Key: "a.example.com"},
		{Type: graph.TypeHost, Key: "evil.test"},
	}
	kept, err := scopeSeeds(p, seeds)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0].Key != "a.example.com" {
		t.Errorf("kept = %+v, want only a.example.com", kept)
	}
	if _, err := scopeSeeds(p, []graph.Seed{{Type: graph.TypeHost, Key: "evil.test"}}); err == nil || !strings.Contains(err.Error(), "inside the configured scope") {
		t.Errorf("all-out-of-scope seeds should be refused, got %v", err)
	}
}

func TestDeriveTargetScopeCoversTargetWithoutExplicitFlag(t *testing.T) {
	p, err := deriveTargetScope([]graph.Seed{
		{Type: graph.TypeURL, Key: "http://app.example.test:8080/login"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"http://app.example.test:8080/login", "http://sub.app.example.test/", "http://elsewhere.test/"} {
		want := key != "http://elsewhere.test/"
		if got := p.Allows(graph.TypeURL, key); got != want {
			t.Errorf("allows(%q) = %v, want %v", key, got, want)
		}
	}
	if _, err := deriveTargetScope([]graph.Seed{{Type: graph.TypeASN, Key: "AS64512"}}); err == nil {
		t.Error("ASN-only target should still need an explicit scope")
	}
}
