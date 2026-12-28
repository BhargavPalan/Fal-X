package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

func TestSeedsForNormalisesAndValidates(t *testing.T) {
	cases := []struct {
		in   string
		want []graph.Seed
	}{
		{"example.com", []graph.Seed{{Type: graph.TypeHost, Key: "example.com"}, {Type: graph.TypeDomain, Key: "example.com"}}},
		{"  HTTPS://Example.COM/path?q=1 ", []graph.Seed{
			{Type: graph.TypeURL, Key: "HTTPS://Example.COM/path?q=1"},
			{Type: graph.TypeHost, Key: "example.com"},
			{Type: graph.TypeDomain, Key: "example.com"},
		}},
		{"Example.COM.", []graph.Seed{{Type: graph.TypeHost, Key: "example.com"}, {Type: graph.TypeDomain, Key: "example.com"}}},
		{"https://Example.COM:8443/app", []graph.Seed{
			{Type: graph.TypeURL, Key: "https://Example.COM:8443/app"},
			{Type: graph.TypeHost, Key: "example.com"},
			{Type: graph.TypeDomain, Key: "example.com"},
			{Type: graph.TypeService, Key: "example.com:8443"},
		}},
		{"http://127.0.0.1:8089/login", []graph.Seed{
			{Type: graph.TypeURL, Key: "http://127.0.0.1:8089/login"},
			{Type: graph.TypeIP, Key: "127.0.0.1"},
			{Type: graph.TypeService, Key: "127.0.0.1:8089"},
		}},
		{"example.com:8080", []graph.Seed{
			{Type: graph.TypeHost, Key: "example.com"},
			{Type: graph.TypeDomain, Key: "example.com"},
			{Type: graph.TypeService, Key: "example.com:8080"},
		}},
		{"192.0.2.10", []graph.Seed{{Type: graph.TypeIP, Key: "192.0.2.10"}}},
		{"2001:db8::1", []graph.Seed{{Type: graph.TypeIP, Key: "2001:db8::1"}}},
		{"192.0.2.0/24", []graph.Seed{{Type: graph.TypeNetblock, Key: "192.0.2.0/24"}}},
		{"AS64512", []graph.Seed{{Type: graph.TypeASN, Key: "AS64512"}}},
	}
	for _, c := range cases {
		got := seedsFor(c.in)
		if len(got) != len(c.want) {
			t.Errorf("seedsFor(%q) = %+v, want %+v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("seedsFor(%q)[%d] = %+v, want %+v", c.in, i, got[i], c.want[i])
			}
		}
	}
	for _, bad := range []string{"", "   ", "example .com", "exa_mple.com", "-bad.example.com", "https://", "example.com:99999", "example.com:abc"} {
		if got := seedsFor(bad); len(got) != 0 {
			t.Errorf("seedsFor(%q) = %+v, want nothing", bad, got)
		}
	}
}

func TestDryRunPlanMatchesEngineSourceSelection(t *testing.T) {
	seed := []graph.Seed{{Type: graph.TypeHost, Key: "example.com"}}

	out := captureStdout(t, func() {
		printScanPlan(seed, "active", 2, 2000, 1000, sources.Env{})
	})
	if !strings.Contains(out, "native/http") {
		t.Errorf("active plan should list native/http:\n%s", out)
	}
	if strings.Contains(out, "native/dnsbrute") || strings.Contains(out, "native/portscan") {
		t.Errorf("active plan must not list heavy sources:\n%s", out)
	}
	if strings.Contains(out, "premium/shodan") {
		t.Errorf("plan lists a premium source with no key configured:\n%s", out)
	}

	out = captureStdout(t, func() {
		printScanPlan(seed, "full", 2, 2000, 1000, sources.Env{Keys: map[string]string{"shodan": "key"}})
	})
	if !strings.Contains(out, "native/dnsbrute") || !strings.Contains(out, "premium/shodan") {
		t.Errorf("full plan with a Shodan key should list heavy and keyed sources:\n%s", out)
	}

	out = captureStdout(t, func() {
		printScanPlan(seed, "passive", 2, 2000, 1000, sources.Env{})
	})
	if !strings.Contains(out, "native/ct") || strings.Contains(out, "native/http") {
		t.Errorf("passive plan should list passive sources only:\n%s", out)
	}
}

func TestLoadSourceEnvReadsProjectCredentialFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", ".env"), []byte("SHODAN_API_KEY=from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FALX_HOME", dir)
	t.Setenv("SHODAN_API_KEY", "")
	env, err := loadSourceEnv()
	if err != nil {
		t.Fatal(err)
	}
	if env.Keys["shodan"] != "from-file" {
		t.Errorf("shodan key = %q, want from-file", env.Keys["shodan"])
	}
}
