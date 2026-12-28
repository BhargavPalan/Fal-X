package native

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// CheckMatcher is one condition in a custom check.
type CheckMatcher struct {
	Type     string `yaml:"type" json:"type"` // status, body_contains, body_regex, header_contains, header_regex
	Value    any    `yaml:"value" json:"value"`
	Part     string `yaml:"part" json:"part"` // header name for header_* matchers
	Negative bool   `yaml:"negative" json:"negative"`
}

// CustomCheck is a user-defined HTTP check loaded from YAML or JSON.
type CustomCheck struct {
	ID          string            `yaml:"id" json:"id"`
	Name        string            `yaml:"name" json:"name"`
	Severity    string            `yaml:"severity" json:"severity"`
	Path        string            `yaml:"path" json:"path"`
	Method      string            `yaml:"method" json:"method"`
	Headers     map[string]string `yaml:"headers" json:"headers"`
	Body        string            `yaml:"body" json:"body"`
	Matchers    []CheckMatcher    `yaml:"matchers" json:"matchers"`
	CWE         []string          `yaml:"cwe" json:"cwe"`
	OWASP       string            `yaml:"owasp" json:"owasp"`
	Impact      string            `yaml:"impact" json:"impact"`
	Remediation string            `yaml:"remediation" json:"remediation"`
	References  []string          `yaml:"references" json:"references"`
}

var customCheckIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$`)

// CustomChecks runs user-defined YAML/JSON HTTP checks once per origin.
type CustomChecks struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewCustomChecks returns the custom check source.
func NewCustomChecks() *CustomChecks { return &CustomChecks{} }

// Capability marks it active, heavy and consuming a URL.
func (c *CustomChecks) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/customchecks",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding, graph.TypeURL},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is true; with no CheckDirs configured Collect is a no-op.
func (c *CustomChecks) Available(sources.Env) bool { return true }

// Collect evaluates configured custom checks against the URL's origin.
func (c *CustomChecks) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	env := sources.EnvFromContext(ctx)
	if len(env.CheckDirs) == 0 {
		return nil
	}
	if sources.IsStaticAssetURL(in.Key) || sources.IsLogoutURL(in.Key) {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok {
		return nil
	}
	origin := u.Scheme + "://" + u.Host
	c.mu.Lock()
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	if c.seen[origin] {
		c.mu.Unlock()
		return nil
	}
	c.seen[origin] = true
	c.mu.Unlock()

	checks, err := loadCustomChecks(env.CheckDirs)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // custom checks should work against self-signed targets
		},
	}
	for _, chk := range checks {
		if err := ctx.Err(); err != nil {
			return nil //nolint:nilerr // cancellation stops custom checks without failing the scan
		}
		target := expandVars(chk.Path, u, origin)
		if target == "" {
			target = origin + "/"
		} else if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			if !strings.HasPrefix(target, "/") {
				target = "/" + target
			}
			target = origin + target
		}
		method := strings.ToUpper(strings.TrimSpace(chk.Method))
		bodyText := expandVars(chk.Body, u, origin)
		if method == "" {
			if bodyText != "" {
				method = http.MethodPost
			} else {
				method = http.MethodGet
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(bodyText))
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "fal-x")
		for k, v := range chk.Headers {
			req.Header.Set(k, expandVars(v, u, origin))
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
		_ = resp.Body.Close()
		if !matchCustomCheck(chk, resp.StatusCode, resp.Header, body) {
			continue
		}
		value := strings.ToLower(strings.TrimSpace(chk.Severity)) + " custom-" + chk.ID
		if strings.TrimSpace(chk.Severity) == "" {
			value = "medium custom-" + chk.ID
		}
		evidence := "custom check " + chk.ID + " matched"
		if chk.Name != "" {
			evidence = "custom check " + chk.ID + " (" + chk.Name + ") matched"
		}
		repro := customCurl(method, target, bodyText, chk.Headers)
		targetEntity := sink.Entity(graph.TypeURL, target, target)
		recordWebFinding(sink, targetEntity, value, "custom", evidence, repro, 0.9)
		if len(chk.CWE) > 0 || chk.OWASP != "" || chk.Impact != "" || chk.Remediation != "" || len(chk.References) > 0 {
			meta, _ := json.Marshal(map[string]any{
				"cwe": chk.CWE, "owasp": chk.OWASP, "impact": chk.Impact,
				"remediation": chk.Remediation, "references": chk.References,
			})
			sink.Fact(targetEntity, "custom_meta", value+" | "+string(meta), 0.9)
		}
	}
	return nil
}

func expandVars(s string, u *url.URL, origin string) string {
	hostname := u.Hostname()
	r := strings.NewReplacer(
		"{{BaseURL}}", origin,
		"{{RootURL}}", origin,
		"{{Hostname}}", hostname,
		"{{Host}}", u.Host,
		"{{Port}}", u.Port(),
		"{{Scheme}}", u.Scheme,
		"{{Path}}", u.Path,
	)
	return r.Replace(s)
}

func matchCustomCheck(chk CustomCheck, status int, hdr http.Header, body []byte) bool {
	if len(chk.Matchers) == 0 {
		return false
	}
	for _, m := range chk.Matchers {
		val := fmt.Sprint(m.Value)
		ok := false
		switch strings.ToLower(strings.TrimSpace(m.Type)) {
		case "status":
			ok = fmt.Sprint(status) == strings.TrimSpace(val)
		case "body_contains":
			ok = strings.Contains(string(body), val)
		case "body_regex":
			re, err := regexp.Compile(val)
			ok = err == nil && re.Match(body)
		case "header_contains":
			if hdr != nil && m.Part != "" {
				ok = strings.Contains(hdr.Get(m.Part), val)
			}
		case "header_regex":
			if hdr != nil && m.Part != "" {
				re, err := regexp.Compile(val)
				ok = err == nil && re.MatchString(hdr.Get(m.Part))
			}
		default:
			ok = false
		}
		if m.Negative {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

func customCurl(method, target, body string, headers map[string]string) string {
	parts := []string{"curl -sSk"}
	if method != http.MethodGet {
		parts = append(parts, "-X", method)
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, "-H", "'"+k+": "+headers[k]+"'")
	}
	if body != "" {
		parts = append(parts, "--data-binary", "'"+strings.ReplaceAll(body, "'", `'"'"'`)+"'")
	}
	parts = append(parts, "'"+target+"'")
	return strings.Join(parts, " ")
}

type customCheckDoc struct {
	Checks []CustomCheck `yaml:"checks"`
}

func loadCustomChecks(dirs []string) ([]CustomCheck, error) {
	var files []string
	seenFile := map[string]bool{}
	addFile := func(p string) {
		if filepath.Ext(p) != ".yaml" && filepath.Ext(p) != ".yml" && filepath.Ext(p) != ".json" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if !seenFile[p] {
			seenFile[p] = true
			files = append(files, p)
		}
	}
	for _, entry := range dirs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		st, err := os.Stat(entry)
		if err != nil {
			return nil, fmt.Errorf("customchecks: %s: %w", entry, err)
		}
		if !st.IsDir() {
			addFile(entry)
			continue
		}
		_ = filepath.WalkDir(entry, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil //nolint:nilerr // unreadable entries are skipped during discovery
			}
			addFile(p)
			return nil
		})
	}
	sort.Strings(files)
	var out []CustomCheck
	seenID := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file) //nolint:gosec // custom check paths are operator supplied
		if err != nil {
			return nil, fmt.Errorf("customchecks: %w", err)
		}
		var doc customCheckDoc
		var errDoc error
		if strings.HasSuffix(file, ".json") {
			errDoc = json.Unmarshal(raw, &doc)
		} else {
			errDoc = yaml.Unmarshal(raw, &doc)
		}
		var checks []CustomCheck
		if errDoc == nil && len(doc.Checks) > 0 {
			checks = doc.Checks
		} else {
			var one CustomCheck
			if strings.HasSuffix(file, ".json") {
				err = json.Unmarshal(raw, &one)
			} else {
				err = yaml.Unmarshal(raw, &one)
			}
			if err != nil {
				return nil, fmt.Errorf("customchecks: parse %s: %w", file, err)
			}
			checks = []CustomCheck{one}
		}
		for _, c := range checks {
			if !customCheckIDRe.MatchString(c.ID) {
				return nil, fmt.Errorf("customchecks: %s: invalid check id %q", file, c.ID)
			}
			if len(c.Matchers) == 0 {
				return nil, fmt.Errorf("customchecks: %s: check %q has no matchers", file, c.ID)
			}
			if seenID[c.ID] {
				continue
			}
			seenID[c.ID] = true
			out = append(out, c)
		}
	}
	return out, nil
}
