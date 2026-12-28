package main

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/BhargavPalan/Fal-X/internal/logging"
)

// fileConfig holds scan/monitor defaults read from --config. Pointer fields
// distinguish "absent" from an explicit zero value.
type fileConfig struct {
	Profile       string   `yaml:"profile"`
	Proxy         string   `yaml:"proxy"`
	Mode          *string  `yaml:"mode"`
	Depth         *int     `yaml:"depth"`
	Budget        *int     `yaml:"budget"`
	RateLimit     *float64 `yaml:"rate_limit"`
	HostRateLimit *float64 `yaml:"per_host_rate_limit"`
	Concurrency   *int     `yaml:"concurrency"`
	Checks        []string `yaml:"checks"`
	Wordlist      string   `yaml:"wordlist"`
	ParamWordlist string   `yaml:"param_wordlist"`
}

func loadFileConfig(path string) (fileConfig, error) {
	var cfg fileConfig
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return cfg, logging.Usagef("config: %v", err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, logging.Usagef("config: parse %s: %v", path, err)
	}
	return cfg, nil
}

func splitWordlistFile(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied wordlist path
	if err != nil {
		return nil, logging.Usagef("wordlist: %v", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out, nil
}

// resolvedOptions are runtime settings shared by scan and monitor.
type resolvedOptions struct {
	CheckDirs   []string
	DirWordlist []string
	ParamWords  []string
}

// resolveRuntimeOptions applies --config values (for flags not explicitly set),
// then --profile presets for still-unset settings, loads custom wordlists and
// validates/sets the proxy environment for target-facing clients and tools.
func resolveRuntimeOptions(fs *flag.FlagSet, cfgPath, profile, proxy, wordlist, paramWordlist string, checks []string,
	mode *string, depth, budget *int, rateLimit, hostRateLimit *float64, concurrency *int) (resolvedOptions, error) {
	var out resolvedOptions
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	cfg, err := loadFileConfig(cfgPath)
	if err != nil {
		return out, err
	}
	configSet := map[string]bool{}
	if !explicit["mode"] && cfg.Mode != nil {
		*mode = *cfg.Mode
		configSet["mode"] = true
	}
	if !explicit["depth"] && cfg.Depth != nil {
		*depth = *cfg.Depth
		configSet["depth"] = true
	}
	if !explicit["budget"] && cfg.Budget != nil {
		*budget = *cfg.Budget
		configSet["budget"] = true
	}
	if !explicit["rate-limit"] && cfg.RateLimit != nil {
		*rateLimit = *cfg.RateLimit
		configSet["rate-limit"] = true
	}
	if !explicit["per-host-rate-limit"] && cfg.HostRateLimit != nil {
		*hostRateLimit = *cfg.HostRateLimit
		configSet["per-host-rate-limit"] = true
	}
	if !explicit["concurrency"] && cfg.Concurrency != nil {
		*concurrency = *cfg.Concurrency
		configSet["concurrency"] = true
	}
	if !explicit["proxy"] && strings.TrimSpace(proxy) == "" {
		proxy = cfg.Proxy
	}
	if !explicit["profile"] && strings.TrimSpace(profile) == "" {
		profile = cfg.Profile
	}
	checks = append(append([]string{}, checks...), cfg.Checks...)
	if !explicit["wordlist"] && strings.TrimSpace(wordlist) == "" {
		wordlist = cfg.Wordlist
	}
	if !explicit["param-wordlist"] && strings.TrimSpace(paramWordlist) == "" {
		paramWordlist = cfg.ParamWordlist
	}
	setByRuntime := func(name string) bool { return explicit[name] || configSet[name] }
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "", "standard":
	case "quick":
		if !setByRuntime("mode") {
			*mode = "active"
		}
		if !setByRuntime("depth") {
			*depth = 1
		}
		if !setByRuntime("budget") {
			*budget = 400
		}
	case "deep":
		if !setByRuntime("depth") {
			*depth = 3
		}
		if !setByRuntime("budget") {
			*budget = 5000
		}
	case "stealth":
		if !setByRuntime("mode") {
			*mode = "active"
		}
		if !setByRuntime("depth") {
			*depth = 1
		}
		if !setByRuntime("budget") {
			*budget = 500
		}
		if !setByRuntime("rate-limit") {
			*rateLimit = 2
		}
		if !setByRuntime("concurrency") {
			*concurrency = 4
		}
	default:
		return out, logging.Usagef("unknown profile %q (expected quick, standard, deep or stealth)", profile)
	}
	for _, d := range checks {
		d = strings.TrimSpace(d)
		if d != "" {
			out.CheckDirs = append(out.CheckDirs, d)
		}
	}
	if out.DirWordlist, err = splitWordlistFile(wordlist); err != nil {
		return out, err
	}
	if out.ParamWords, err = splitWordlistFile(paramWordlist); err != nil {
		return out, err
	}
	proxy = strings.TrimSpace(proxy)
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.Host == "" {
			return out, logging.Usagef("invalid --proxy %q: expected http(s):// or socks5:// URL", proxy)
		}
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			_ = os.Setenv(key, proxy)
		}
	}
	return out, nil
}

// applyToEnv copies resolved runtime options onto a source environment.
func (o resolvedOptions) applyToEnvString() string {
	return fmt.Sprintf("checks=%d dir_wordlist=%d param_wordlist=%d", len(o.CheckDirs), len(o.DirWordlist), len(o.ParamWords))
}
