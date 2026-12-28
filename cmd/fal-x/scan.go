package main

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/engine"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/recon"
	"github.com/BhargavPalan/Fal-X/internal/sources"
	"github.com/BhargavPalan/Fal-X/internal/util"
)

// runScan drives the self-driving recon engine against one or more seeds, writing
// everything it finds into the entity graph. It is the scan command.
func runScan(ctx context.Context, args []string) error {
	fs := flagSet("scan")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	outputRoot := fs.String("output", "output", "root directory for the structured run output")
	mode := fs.String("mode", "full", "passive (no packets to the target), active, or full (default)")
	depth := fs.Int("depth", 2, "how many hops from a seed the engine may follow (0 = unbounded)")
	budget := fs.Int("budget", 2000, "total source-call budget (0 = unbounded)")
	fanout := fs.Int("max-fanout", 1000, "cap on new entities enqueued per source call (0 = unbounded)")
	dryRun := fs.Bool("dry-run", false, "print what would run and contact nothing")
	quiet := fs.Bool("quiet", false, "log errors only")
	debug := fs.Bool("debug", false, "verbose internal logging")
	asJSON := fs.Bool("json", false, "machine-readable logging")
	var scopeValues multiFlag
	fs.Var(&scopeValues, "scope", "scope allowlist: domain, host, IP, CIDR or URL (repeatable, comma-separated; required for --mode full)")
	scopeFile := fs.String("scope-file", "", "file of scope allowlist entries, one per line")
	rateLimit := fs.Float64("rate-limit", 0, "maximum source calls per second (0 = unlimited)")
	concurrency := fs.Int("concurrency", 0, "parallel source workers (0 = machine-sized default)")
	hostRateLimit := fs.Float64("per-host-rate-limit", 0, "maximum source calls per second per target host (0 = unlimited)")
	toolTimeout := fs.Duration("tool-timeout", 2*time.Minute, "maximum runtime for each shell-out tool (0 = tool runner default)")
	nucleiSeverity := fs.String("nuclei-severity", "medium,high,critical", "comma-separated nuclei severities")
	nucleiTags := fs.String("nuclei-tags", "", "comma-separated nuclei tags to include")
	var nucleiTemplates multiFlag
	fs.Var(&nucleiTemplates, "nuclei-templates", "nuclei template path or name to include (repeatable, comma-separated)")
	var customChecks multiFlag
	fs.Var(&customChecks, "checks", "custom check YAML/JSON file or directory (repeatable, comma-separated)")
	var pluginPaths multiFlag
	fs.Var(&pluginPaths, "plugin", "Go plugin source file (.so) to load (repeatable, comma-separated)")
	dirWordlist := fs.String("wordlist", "", "extra content-discovery paths file, one path per line")
	paramWordlist := fs.String("param-wordlist", "", "extra parameter names file, one name per line")
	profile := fs.String("profile", "", "scan preset: quick, standard, deep or stealth")
	proxyURL := fs.String("proxy", "", "HTTP(S)/SOCKS5 proxy URL for target requests and shell-out tools")
	configFile := fs.String("config", "", "YAML config file with scan defaults")
	checkpoint := fs.String("checkpoint", "", "write a resumable scan checkpoint to this file")
	resumeScan := fs.Bool("resume", false, "resume the checkpoint at --checkpoint")
	var auth authFlags
	addAuthFlags(fs, &auth)
	if err := parseFlags(fs, "fal-x scan <domain|host|url|ip|cidr|asn>... [--mode] [--depth N] [--budget N] [--org slug] [--scope value] [--profile quick|standard|deep|stealth] [--checks dir] [--config file]", args); err != nil {
		return err
	}
	rtOpts, err := resolveRuntimeOptions(fs, *configFile, *profile, *proxyURL, *dirWordlist, *paramWordlist, customChecks,
		mode, depth, budget, rateLimit, hostRateLimit, concurrency)
	if err != nil {
		return err
	}
	if err := loadPlugins(pluginPaths); err != nil {
		return logging.Runtimef("%v", err)
	}

	passiveOnly := false
	switch *mode {
	case "passive":
		passiveOnly = true
	case "active", "full":
	default:
		return logging.Usagef("unknown mode %q (expected passive, active or full)", *mode)
	}

	var seeds []graph.Seed
	for _, a := range fs.Args() {
		seeds = append(seeds, seedsFor(a)...)
	}
	if len(seeds) == 0 {
		return logging.Usagef("scan needs at least one target (domain, host, URL, IP, CIDR or ASN)")
	}
	if *resumeScan && strings.TrimSpace(*checkpoint) == "" {
		return logging.Usagef("--resume requires --checkpoint")
	}
	if *rateLimit < 0 {
		return logging.Usagef("--rate-limit cannot be negative")
	}
	if *hostRateLimit < 0 {
		return logging.Usagef("--per-host-rate-limit cannot be negative")
	}
	if *concurrency < 0 {
		return logging.Usagef("--concurrency cannot be negative")
	}
	if *toolTimeout < 0 {
		return logging.Usagef("--tool-timeout cannot be negative")
	}
	workers := *concurrency
	if workers == 0 {
		workers = engine.DefaultConcurrency()
	}
	policy, err := buildScope(scopeValues, *scopeFile)
	if err != nil {
		return err
	}
	if *mode == "full" && policy.Empty() {
		policy, err = deriveTargetScope(seeds)
		if err != nil {
			return err
		}
		logging.Info("scope: using target(s) as scope; pass --scope to override")
	}
	if seeds, err = scopeSeeds(policy, seeds); err != nil {
		return err
	}

	// Logging flags work after the command name too, so "fal-x scan host --quiet"
	// behaves as expected.
	applyLogging(&globals{debug: *debug, quiet: *quiet, json: *asJSON})

	env, err := loadSourceEnv()
	if err != nil {
		return err
	}
	env.CheckDirs = rtOpts.CheckDirs
	env.DirWordlist = rtOpts.DirWordlist
	env.ParamWordlist = rtOpts.ParamWords

	if *dryRun {
		printScanPlan(seeds, *mode, *depth, *budget, *fanout, env)
		return nil
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	id, err := db.EnsureOrg(ctx, orgSlug(*org), orgSlug(*org))
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	authCfg, err := auth.build(ctx, env)
	if err != nil {
		return err
	}
	env.Auth = authCfg
	env.Auth2, err = auth.buildSecondary(ctx, env)
	if err != nil {
		return err
	}
	env.Personas, err = auth.buildPersonas(ctx, env)
	if err != nil {
		return err
	}
	env.Throttle = sources.NewThrottle()
	env.ToolTimeout = *toolTimeout
	env.NucleiSeverity = *nucleiSeverity
	env.NucleiTags = *nucleiTags
	env.NucleiTemplates = nucleiTemplates

	started := time.Now()
	env.ArtifactDir = filepath.Join(*outputRoot, sanitiseLabel(fs.Arg(0)), util.RunStamp(started))
	logging.Info("scan starting: %d seed(s), mode %s", len(seeds), *mode)
	stats, err := recon.Run(ctx, scoped, id, recon.Options{
		Seeds:         seeds,
		Brake:         engine.Brake{MaxDepth: *depth, Budget: *budget, MaxFanout: *fanout},
		PassiveOnly:   passiveOnly,
		Full:          *mode == "full",
		Env:           env,
		Scope:         policy,
		RateLimit:     *rateLimit,
		Concurrency:   workers,
		HostRateLimit: *hostRateLimit,
		Checkpoint:    *checkpoint,
		Resume:        *resumeScan,
	})
	if err != nil {
		return logging.Runtimef("%v", err)
	}

	logging.Ok("scan complete: %d entities worked, %d source runs, %d cache hits, %d discovered, %d source error(s)",
		stats.Jobs, stats.Collects, stats.CacheHits, stats.Produced, stats.Errors)
	if err := summarizeGraph(ctx, scoped); err != nil {
		return err
	}
	runMatchPass(ctx, scoped, id)
	if err := recordFindingSnapshot(ctx, scoped); err != nil {
		logging.Warn("snapshot: %v", err)
	}

	scopeText := strings.Join(scopeValues, ",")
	if scopeText == "" {
		scopeText = *scopeFile
	}
	target := fs.Arg(0)
	dir, outErr := writeRunOutput(ctx, scoped, runOutputMeta{
		OutputRoot:  *outputRoot,
		Target:      target,
		Label:       sanitiseLabel(target),
		Started:     started,
		Ended:       time.Now(),
		Mode:        *mode,
		Org:         orgSlug(*org),
		Scope:       scopeText,
		Seeds:       seeds,
		Stats:       stats,
		BudgetLimit: *budget,
	})
	if outErr != nil {
		logging.Warn("output: %v", outErr)
	} else {
		logging.Ok("wrote run directory %s", dir)
	}
	return nil
}

// summarizeGraph prints the entity counts by type after a run.
func summarizeGraph(ctx context.Context, db interface {
	InTx(context.Context, func(*sql.Tx) error) error
}) error {
	var counts map[graph.EntityType]int
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		counts, err = graph.CountByType(ctx, tx)
		return err
	}); err != nil {
		return logging.Runtimef("%v", err)
	}
	if len(counts) == 0 {
		return nil
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, string(t))
	}
	sort.Strings(types)
	fmt.Println("\ngraph:")
	for _, t := range types {
		fmt.Printf("  %-14s %d\n", t, counts[graph.EntityType(t)])
	}
	return nil
}

// seedsFor classifies a raw target into one or more typed seeds. An address is an
// IP, a prefix is a netblock, ASnnnn is an ASN. A URL is reduced to its hostname so
// pasting one works. A name is seeded as both a host (to resolve) and a domain (to
// enumerate subdomains from certificate transparency), so one target drives both
// discovery paths without the operator choosing. A malformed name yields nothing
// rather than becoming a seed whose requests would be malformed too.
func seedsFor(raw string) []graph.Seed {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return nil
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
		if host == "" {
			return nil
		}
		seeds := []graph.Seed{{Type: graph.TypeURL, Key: strings.TrimSpace(s)}}
		var svc *graph.Seed
		if port := u.Port(); port != "" && !defaultPort(u.Scheme, port) {
			svc = &graph.Seed{Type: graph.TypeService, Key: net.JoinHostPort(host, port)}
		}
		if _, err := netip.ParseAddr(host); err == nil {
			seeds = append(seeds, graph.Seed{Type: graph.TypeIP, Key: host})
			if svc != nil {
				seeds = append(seeds, *svc)
			}
			return seeds
		}
		if !validSeedHost(host) {
			return nil
		}
		seeds = append(seeds,
			graph.Seed{Type: graph.TypeHost, Key: host},
			graph.Seed{Type: graph.TypeDomain, Key: host},
		)
		if svc != nil {
			seeds = append(seeds, *svc)
		}
		return seeds
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" {
		return nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return []graph.Seed{{Type: graph.TypeIP, Key: s}}
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return []graph.Seed{{Type: graph.TypeNetblock, Key: s}}
	}
	if up := strings.ToUpper(s); strings.HasPrefix(up, "AS") && allDigits(up[2:]) {
		return []graph.Seed{{Type: graph.TypeASN, Key: "AS" + up[2:]}}
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if !validPort(port) || host == "" {
			return nil
		}
		svc := graph.Seed{Type: graph.TypeService, Key: net.JoinHostPort(host, port)}
		if _, err := netip.ParseAddr(host); err == nil {
			return []graph.Seed{{Type: graph.TypeIP, Key: host}, svc}
		}
		if !validSeedHost(host) {
			return nil
		}
		return []graph.Seed{{Type: graph.TypeHost, Key: host}, {Type: graph.TypeDomain, Key: host}, svc}
	}
	if !validSeedHost(s) {
		return nil
	}
	return []graph.Seed{{Type: graph.TypeHost, Key: s}, {Type: graph.TypeDomain, Key: s}}
}

// defaultPort reports whether port is the default port for scheme, so an explicit
// default port seed does not add a redundant service target.
func defaultPort(scheme, port string) bool {
	return (strings.EqualFold(scheme, "http") && port == "80") || (strings.EqualFold(scheme, "https") && port == "443")
}

// validPort reports whether port is a decimal port number in range.
func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// validSeedHost reports whether s is a plausible host or domain name: one or more
// dot-separated labels of letters, digits and hyphens, with no empty label.
func validSeedHost(s string) bool {
	if len(s) > 253 {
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

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// printScanPlan shows what a scan would do, for --dry-run. It opens no database and
// contacts nothing. Sources are filtered the same way the engine filters them, so
// the plan lists what will actually run rather than everything registered.
func printScanPlan(seeds []graph.Seed, mode string, depth, budget, fanout int, env sources.Env) {
	fmt.Println("scan plan (dry run, nothing will be contacted):")
	fmt.Printf("  mode: %s\n", mode)
	fmt.Printf("  depth: %s   budget: %s   max-fanout: %s\n",
		unbounded(depth), unbounded(budget), unbounded(fanout))
	fmt.Printf("  targets (%d):\n", len(seeds))
	for _, s := range seeds {
		fmt.Printf("    %-8s %s\n", s.Type, s.Key)
	}
	var names []string
	for _, src := range recon.DefaultRegistry().All() {
		c := src.Capability()
		if mode == "passive" && !c.Passive {
			continue
		}
		if c.Heavy && mode != "full" {
			continue
		}
		if !src.Available(env) {
			continue
		}
		names = append(names, c.Name)
	}
	sort.Strings(names)
	fmt.Printf("  sources: %s\n", strings.Join(names, ", "))
}

// unbounded renders a brake dimension, showing 0 as "unbounded".
func unbounded(n int) string {
	if n <= 0 {
		return "unbounded"
	}
	return strconv.Itoa(n)
}
