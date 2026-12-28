package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/engine"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/monitor"
	"github.com/BhargavPalan/Fal-X/internal/recon"
	"github.com/BhargavPalan/Fal-X/internal/sources"
	"github.com/BhargavPalan/Fal-X/internal/verify"
)

// runMonitor re-scans one or more seeds on a schedule and reports what changed since the
// previous scan, alerting to standard output and an optional webhook.
func runMonitor(ctx context.Context, args []string) error {
	fs := flagSet("monitor")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug (default $FALX_ORG, then \"default\")")
	mode := fs.String("mode", "full", "passive (no packets to the target), active, or full (default)")
	depth := fs.Int("depth", 2, "how many hops from a seed the engine may follow (0 = unbounded)")
	budget := fs.Int("budget", 2000, "total source-call budget (0 = unbounded)")
	fanout := fs.Int("max-fanout", 1000, "cap on new entities enqueued per source call (0 = unbounded)")
	interval := fs.Duration("interval", 0, "re-scan every interval, e.g. 6h (0 = run once and exit)")
	webhook := fs.String("webhook", "", "POST change events as JSON to this URL")
	slackURL := fs.String("slack", "", "POST change events as a Slack incoming-webhook message to this URL")
	discordURL := fs.String("discord", "", "POST change events as a Discord webhook message to this URL")
	verifyRuns := fs.Bool("verify", false, "run read-only finding verification after each scan cycle")
	baselinePath := fs.String("baseline", "", "JSON baseline file: suppress alerts for matching findings")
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
	var auth authFlags
	addAuthFlags(fs, &auth)
	if err := parseFlags(fs, "fal-x monitor <domain|host|url|ip|cidr|asn>... [--interval 6h] [--webhook url] [--mode] [--org slug] [--scope value] [--profile quick|standard|deep|stealth] [--checks dir]", args); err != nil {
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
		return logging.Usagef("monitor needs at least one target (domain, host, URL, IP, CIDR or ASN)")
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
	applyLogging(&globals{debug: *debug, quiet: *quiet, json: *asJSON})

	env, err := loadSourceEnv()
	if err != nil {
		return err
	}
	env.CheckDirs = rtOpts.CheckDirs
	env.DirWordlist = rtOpts.DirWordlist
	env.ParamWordlist = rtOpts.ParamWords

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

	opts := recon.Options{
		Seeds:         seeds,
		Brake:         engine.Brake{MaxDepth: *depth, Budget: *budget, MaxFanout: *fanout},
		PassiveOnly:   passiveOnly,
		Full:          *mode == "full",
		Env:           env,
		Scope:         policy,
		RateLimit:     *rateLimit,
		Concurrency:   workers,
		HostRateLimit: *hostRateLimit,
	}
	client := &http.Client{Timeout: 15 * time.Second}
	baselineEntries, _, baselineErr := loadGateBaseline(*baselinePath, time.Now().UTC())
	if baselineErr != nil {
		return logging.Runtimef("baseline: %v", baselineErr)
	}

	for {
		// Capture the cutoff from the database clock before the scan, so "changed since the
		// previous run" is exactly what this scan newly discovers, regardless of any skew
		// between the application host clock and the database host clock.
		cutoff, err := scoped.Now(ctx)
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		logging.Info("monitor: scanning %d seed(s), mode %s", len(seeds), *mode)
		if _, err := recon.Run(ctx, scoped, id, opts); err != nil {
			return logging.Runtimef("%v", err)
		}
		runMatchPass(ctx, scoped, id)
		if *verifyRuns {
			if sum, verr := verify.Run(ctx, scoped, id, verify.NewHTTPChecker()); verr != nil {
				logging.Warn("monitor: verify: %v", verr)
			} else {
				logging.Ok("monitor: verification %d confirmed, %d refuted, %d inconclusive", sum.Confirmed, sum.Refuted, sum.Inconclusive)
			}
		}
		if err := recordFindingSnapshot(ctx, scoped); err != nil {
			logging.Warn("monitor: snapshot: %v", err)
		}
		events, err := monitor.Cycle(ctx, scoped, cutoff, 500)
		if err != nil {
			return logging.Runtimef("%v", err)
		}
		if len(baselineEntries.Entries) > 0 {
			events = filterBaselinedEvents(events, baselineEntries.Entries, time.Now().UTC())
		}
		formatted := monitor.Format(events)
		fmt.Println(formatted)
		if *webhook != "" {
			if err := monitor.Webhook(ctx, client, *webhook, events); err != nil {
				logging.Warn("monitor: webhook: %v", err)
			}
		}
		if *slackURL != "" {
			if err := postChatWebhook(ctx, client, *slackURL, "text", formatted); err != nil {
				logging.Warn("monitor: slack: %v", err)
			}
		}
		if *discordURL != "" {
			if err := postChatWebhook(ctx, client, *discordURL, "content", formatted); err != nil {
				logging.Warn("monitor: discord: %v", err)
			}
		}
		logging.Ok("monitor: cycle complete, %d change(s)", len(events))

		if *interval <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*interval):
		}
	}
}

func postChatWebhook(ctx context.Context, client *http.Client, target, field, text string) error {
	payload, err := json.Marshal(map[string]string{field: text})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "fal-x")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("chat webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
