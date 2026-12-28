package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRuntimeOptionsProfilesConfigAndWordlists(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "falx.yaml")
	wordPath := filepath.Join(dir, "dirs.txt")
	paramPath := filepath.Join(dir, "params.txt")
	if err := os.WriteFile(wordPath, []byte("# comment\nadmin\nbackup\n/admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paramPath, []byte("page\nfilter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("depth: 4\nper_host_rate_limit: 3\nchecks:\n  - "+filepath.ToSlash(dir)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Profile quick applies only flags not explicitly set or configured.
	fs := flagSet("test-profile")
	profile := fs.String("profile", "quick", "")
	mode := fs.String("mode", "full", "")
	depth := fs.Int("depth", 2, "")
	budget := fs.Int("budget", 2000, "")
	rate := fs.Float64("rate-limit", 0, "")
	hostRate := fs.Float64("per-host-rate-limit", 0, "")
	workers := fs.Int("concurrency", 0, "")
	proxy := fs.String("proxy", "", "")
	wordlist := fs.String("wordlist", "", "")
	paramWordlist := fs.String("param-wordlist", "", "")
	configFile := fs.String("config", "", "")
	var checks multiFlag
	fs.Var(&checks, "checks", "")
	if err := parseFlags(fs, "test", []string{"--profile", "quick", "--config", cfgPath, "--wordlist", wordPath, "--param-wordlist", paramPath}); err != nil {
		t.Fatal(err)
	}
	rt, err := resolveRuntimeOptions(fs, *configFile, *profile, *proxy, *wordlist, *paramWordlist, checks,
		mode, depth, budget, rate, hostRate, workers)
	if err != nil {
		t.Fatal(err)
	}
	if *mode != "active" || *budget != 400 {
		t.Errorf("quick profile mode=%q budget=%d, want active/400", *mode, *budget)
	}
	if *depth != 4 {
		t.Errorf("config depth should override profile preset, got %d", *depth)
	}
	if *hostRate != 3 {
		t.Errorf("config per-host rate = %v, want 3", *hostRate)
	}
	if len(rt.CheckDirs) != 1 || len(rt.DirWordlist) != 3 || len(rt.ParamWords) != 2 {
		t.Errorf("resolved options = %+v", rt)
	}
	if rt.DirWordlist[0] != "admin" || rt.ParamWords[1] != "filter" {
		t.Errorf("wordlists = %+v / %+v", rt.DirWordlist, rt.ParamWords)
	}

	// Stealth profile sets rate limit and concurrency; invalid profile fails.
	fs2 := flagSet("test-stealth")
	profile2 := fs2.String("profile", "", "")
	mode2 := fs2.String("mode", "full", "")
	depth2 := fs2.Int("depth", 2, "")
	budget2 := fs2.Int("budget", 2000, "")
	rate2 := fs2.Float64("rate-limit", 0, "")
	hostRate2 := fs2.Float64("per-host-rate-limit", 0, "")
	workers2 := fs2.Int("concurrency", 0, "")
	proxy2 := fs2.String("proxy", "", "")
	wordlist2 := fs2.String("wordlist", "", "")
	paramWordlist2 := fs2.String("param-wordlist", "", "")
	configFile2 := fs2.String("config", "", "")
	var checks2 multiFlag
	fs2.Var(&checks2, "checks", "")
	if err := parseFlags(fs2, "test", []string{"--profile", "stealth"}); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRuntimeOptions(fs2, *configFile2, *profile2, *proxy2, *wordlist2, *paramWordlist2, checks2,
		mode2, depth2, budget2, rate2, hostRate2, workers2); err != nil {
		t.Fatal(err)
	}
	if *mode2 != "active" || *rate2 != 2 || *workers2 != 4 {
		t.Errorf("stealth profile mode=%q rate=%v workers=%d", *mode2, *rate2, *workers2)
	}
	fs3 := flagSet("test-bad-profile")
	profile3 := fs3.String("profile", "nonsense", "")
	mode3 := fs3.String("mode", "full", "")
	depth3 := fs3.Int("depth", 2, "")
	budget3 := fs3.Int("budget", 2000, "")
	rate3 := fs3.Float64("rate-limit", 0, "")
	hostRate3 := fs3.Float64("per-host-rate-limit", 0, "")
	workers3 := fs3.Int("concurrency", 0, "")
	proxy3 := fs3.String("proxy", "", "")
	wordlist3 := fs3.String("wordlist", "", "")
	paramWordlist3 := fs3.String("param-wordlist", "", "")
	configFile3 := fs3.String("config", "", "")
	var checks3 multiFlag
	fs3.Var(&checks3, "checks", "")
	if err := parseFlags(fs3, "test", []string{"--profile", "nonsense"}); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRuntimeOptions(fs3, *configFile3, *profile3, *proxy3, *wordlist3, *paramWordlist3, checks3,
		mode3, depth3, budget3, rate3, hostRate3, workers3); err == nil {
		t.Error("unknown profile should fail")
	}
}
