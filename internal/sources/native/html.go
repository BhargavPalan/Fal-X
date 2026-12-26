package native

import (
	"net/url"
	"regexp"
	"strings"
)

// attrRefRe finds the URL-bearing attributes a page uses to reference other
// resources: links, scripts, stylesheets, images, iframes and form actions.
var attrRefRe = regexp.MustCompile(`(?is)\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)

// extractPageRefs returns the distinct absolute http(s) URLs referenced by a
// page, resolved against base. It ignores fragments, scripts and non-web
// schemes, and keeps only addresses on the same hostname as base.
func extractPageRefs(body []byte, base *url.URL) []string {
	if base == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range attrRefRe.FindAllSubmatch(body, -1) {
		raw := ""
		for _, g := range m[1:] {
			if len(g) > 0 {
				raw = string(g)
				break
			}
		}
		raw = strings.TrimSpace(strings.Trim(raw, "\r\n\t"))
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		lower := strings.ToLower(raw)
		if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") ||
			strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "data:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if abs.Hostname() == "" || !strings.EqualFold(abs.Hostname(), base.Hostname()) {
			continue
		}
		abs.Fragment = ""
		s := abs.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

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
