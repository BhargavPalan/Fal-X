package native

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// attrRefRe finds the URL-bearing attributes a page uses to reference other
// resources: links, scripts, stylesheets, images, iframes and form actions.
var (
	attrRefRe     = regexp.MustCompile(`(?is)\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	dataMainRefRe = regexp.MustCompile(`(?is)\bdata-main\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

// extractPageRefs returns the distinct absolute http(s) URLs referenced by a
// page, resolved against base. It ignores fragments, scripts and non-web
// schemes, and keeps only addresses on the same hostname as base. A RequireJS
// data-main value gets its implicit .js suffix, since the loader requests that
// file even though the attribute omits the extension.
func extractPageRefs(body []byte, base *url.URL) []string {
	if base == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	resolve := func(raw string, addJS bool) {
		raw = strings.TrimSpace(strings.Trim(raw, "\r\n\t"))
		if raw == "" || strings.HasPrefix(raw, "#") {
			return
		}
		lower := strings.ToLower(raw)
		if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") ||
			strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "data:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		if abs.Hostname() == "" || !strings.EqualFold(abs.Hostname(), base.Hostname()) {
			return
		}
		abs.Fragment = ""
		if addJS && path.Ext(abs.Path) == "" {
			abs.Path += ".js"
		}
		s := abs.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	collect := func(re *regexp.Regexp, addJS bool) {
		for _, m := range re.FindAllSubmatch(body, -1) {
			raw := ""
			for _, g := range m[1:] {
				if len(g) > 0 {
					raw = string(g)
					break
				}
			}
			resolve(raw, addJS)
		}
	}
	collect(attrRefRe, false)
	collect(dataMainRefRe, true)
	return out
}

// formQueryURLs turns GET forms into concrete URLs carrying each field's name, so
// the active checks see parameters that only exist as form inputs. POST forms are
// skipped because submitting them can change server state.
func formQueryURLs(body []byte, base *url.URL) []string {
	if base == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range htmlFormRe.FindAllSubmatch(body, -1) {
		attrs, inner := string(m[1]), m[2]
		method := strings.ToLower(strings.TrimSpace(htmlAttr(attrs, "method")))
		if method != "" && method != "get" {
			continue
		}
		action := strings.TrimSpace(htmlAttr(attrs, "action"))
		var ref *url.URL
		var err error
		if action == "" {
			copied := *base
			copied.Fragment = ""
			ref = &copied
		} else if ref, err = url.Parse(action); err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if (abs.Scheme != "http" && abs.Scheme != "https") || abs.Hostname() == "" ||
			!strings.EqualFold(abs.Hostname(), base.Hostname()) {
			continue
		}
		abs.Fragment = ""
		q := abs.Query()
		added := false
		sensitive := sensitiveFormRe.MatchString(abs.Path)
		addField := func(name, val string) {
			if name == "" {
				return
			}
			if sensitiveFormRe.MatchString(name) || sensitiveFormRe.MatchString(val) {
				sensitive = true
			}
			if _, exists := q[name]; exists {
				return
			}
			if val == "" {
				val = "1"
			}
			q.Set(name, val)
			added = true
		}
		for _, tag := range htmlInputRe.FindAllString(string(inner), -1) {
			typ := strings.ToLower(htmlAttr(tag, "type"))
			name := strings.TrimSpace(htmlAttr(tag, "name"))
			val := htmlAttr(tag, "value")
			switch typ {
			case "password":
				sensitive = true
			case "submit", "image":
				if name != "" && !q.Has(name) {
					if val == "" {
						val = "Submit"
					}
					if sensitiveFormRe.MatchString(name) || sensitiveFormRe.MatchString(val) {
						sensitive = true
					}
					q.Set(name, val)
					added = true
				}
			case "button", "reset", "file", "checkbox", "radio":
				if sensitiveFormRe.MatchString(name) {
					sensitive = true
				}
			default:
				addField(name, val)
			}
		}
		for _, tag := range htmlOtherFieldRe.FindAllString(string(inner), -1) {
			addField(strings.TrimSpace(htmlAttr(tag, "name")), htmlAttr(tag, "value"))
		}
		for _, tag := range htmlButtonTagRe.FindAllString(string(inner), -1) {
			if typ := strings.ToLower(htmlAttr(tag, "type")); typ != "" && typ != "submit" {
				continue
			}
			name := strings.TrimSpace(htmlAttr(tag, "name"))
			if name == "" || q.Has(name) {
				continue
			}
			val := htmlAttr(tag, "value")
			if val == "" {
				val = "Submit"
			}
			if sensitiveFormRe.MatchString(name) || sensitiveFormRe.MatchString(val) {
				sensitive = true
			}
			q.Set(name, val)
			added = true
		}
		if !added || sensitive {
			continue
		}
		abs.RawQuery = q.Encode()
		s := abs.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var (
	htmlOtherFieldRe = regexp.MustCompile(`(?is)<(?:select|textarea)\b[^>]*>`)
	htmlButtonTagRe  = regexp.MustCompile(`(?is)<button\b[^>]*>`)
	// sensitiveFormRe keeps GET forms that change credentials or records out of
	// active probing. Fetching or fuzzing such a form could mutate state, which
	// the web checks deliberately never do.
	sensitiveFormRe = regexp.MustCompile(`(?i)(pass(word)?|passwd|pwd|delete|remove|destroy|drop|reset|revoke|log-?out|sign-?out|log-?off|sign-?off|transfer|checkout|purchase|payment|pay|order|approve|reject|disable|enable|update|change|edit|save|create|truncate)`)
)

// queryParamNames returns the distinct non-empty query parameter names in raw.
func queryParamNames(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for name := range u.Query() {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}
