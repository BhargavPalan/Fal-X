package native

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// authFormRe identifies login, registration and logout forms. POST probing skips
// them so it cannot lock accounts, create users or end the scanner's session.
var authFormRe = regexp.MustCompile(`(?i)(^|/)(login|log-in|signin|sign-in|sign_in|logout|log-out|signout|sign-out|register|signup|sign-up|auth)(/|\.|$)`)

// cmdFieldRe and cmdPathRe pick likely command-injection inputs so the extra
// command probes stay bounded to forms where they make sense.
var (
	cmdFieldRe = regexp.MustCompile(`(?i)(^|_)(ip|host|hostname|addr|address|target|domain|cmd|command|ping|lookup|query)($|_)`)
	cmdPathRe  = regexp.MustCompile(`(?i)(exec|command|ping|shell|cmd)`)
	cmdEchoRe  = regexp.MustCompile(`(?i)falx[ \t]*\r?\n[ \t]*cmd`)
)

type formField struct {
	name string
	typ  string
}

type postForm struct {
	action string
	values url.Values
	fields []formField
}

// postForms parses safe POST forms from a page. It keeps hidden CSRF tokens and
// submit controls in the form values and returns up to six text-like fields to
// probe. Credential, delete, update and other state-changing forms are skipped.
func postForms(body []byte, page *url.URL) []postForm {
	var out []postForm
	for _, m := range htmlFormRe.FindAllSubmatch(body, -1) {
		attrs, inner := string(m[1]), string(m[2])
		if strings.ToLower(strings.TrimSpace(htmlAttr(attrs, "method"))) != "post" {
			continue
		}
		target := *page
		if action := strings.TrimSpace(htmlAttr(attrs, "action")); action != "" {
			ref, err := url.Parse(action)
			if err != nil {
				continue
			}
			target = *page.ResolveReference(ref)
		}
		if (target.Scheme != "http" && target.Scheme != "https") ||
			authFormRe.MatchString(target.Path) || sensitiveFormRe.MatchString(target.Path) {
			continue
		}
		sensitive := false
		hasFile := false
		values := url.Values{}
		var fields []formField
		addProbe := func(name, typ string) {
			if name == "" || len(fields) >= 6 {
				return
			}
			for _, f := range fields {
				if f.name == name {
					return
				}
			}
			fields = append(fields, formField{name: name, typ: typ})
		}
		for _, tag := range htmlInputRe.FindAllString(string(inner), -1) {
			typ := strings.ToLower(htmlAttr(tag, "type"))
			name := strings.TrimSpace(htmlAttr(tag, "name"))
			val := htmlAttr(tag, "value")
			if name == "" {
				continue
			}
			if sensitiveFormRe.MatchString(name) {
				sensitive = true
			}
			switch typ {
			case "password":
				sensitive = true
			case "submit", "image":
				if val == "" {
					val = "Submit"
				}
				if sensitiveFormRe.MatchString(val) {
					sensitive = true
				}
				if !values.Has(name) {
					values.Set(name, val)
				}
			case "file":
				hasFile = true
			case "button", "reset":
			case "checkbox", "radio":
				if strings.Contains(strings.ToLower(tag), "checked") {
					if val == "" {
						val = "on"
					}
					values.Set(name, val)
				}
			case "hidden":
				if !values.Has(name) {
					values.Set(name, val)
				}
			default:
				if sensitiveFormRe.MatchString(val) {
					sensitive = true
				}
				if !values.Has(name) {
					if val == "" {
						val = "test"
					}
					values.Set(name, val)
				}
				addProbe(name, typ)
			}
		}
		for _, tag := range htmlOtherFieldRe.FindAllString(string(inner), -1) {
			name := strings.TrimSpace(htmlAttr(tag, "name"))
			if name == "" {
				continue
			}
			if sensitiveFormRe.MatchString(name) {
				sensitive = true
				continue
			}
			val := "1"
			if strings.HasPrefix(strings.ToLower(tag), "<textarea") {
				val = "test"
			}
			if !values.Has(name) {
				values.Set(name, val)
			}
			addProbe(name, "textarea")
		}
		for _, tag := range htmlButtonTagRe.FindAllString(string(inner), -1) {
			if typ := strings.ToLower(htmlAttr(tag, "type")); typ != "" && typ != "submit" {
				continue
			}
			name := strings.TrimSpace(htmlAttr(tag, "name"))
			if name == "" {
				continue
			}
			val := htmlAttr(tag, "value")
			if val == "" {
				val = "Submit"
			}
			if sensitiveFormRe.MatchString(name) || sensitiveFormRe.MatchString(val) {
				sensitive = true
			}
			if !values.Has(name) {
				values.Set(name, val)
			}
		}
		if sensitive || hasFile || len(fields) == 0 || len(values) == 0 {
			continue
		}
		out = append(out, postForm{action: target.String(), values: values, fields: fields})
	}
	return out
}

func cloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in))
	for k, vals := range in {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func (w *WebVuln) post(ctx context.Context, rawURL string, vals url.Values) ([]byte, int, string, http.Header, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(vals.Encode()))
	if err != nil {
		return nil, 0, "", nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0, "", nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxVulnBody))
	return body, resp.StatusCode, strings.ToLower(resp.Header.Get("Content-Type")), resp.Header, true
}

// probePostForms tests safe POST forms for reflected XSS, error-based SQL
// injection and simple OS command injection. It keeps hidden CSRF fields and
// submit values, changes one field at a time and never follows redirects.
func (w *WebVuln) probePostForms(ctx context.Context, page *url.URL, baseBody []byte, sink sources.Sink, self graph.Ref) {
	lowerBase := strings.ToLower(string(baseBody))
	for i, form := range postForms(baseBody, page) {
		if i >= 4 {
			break
		}
		xssFound, sqliFound, cmdFound, ssrfFound, sstiFound, storedChecked := false, false, false, false, false, false
		for _, field := range form.fields {
			if !xssFound || !storedChecked {
				vals := cloneValues(form.values)
				vals.Set(field.name, xssMarker)
				body, status, ct, _, ok := w.post(ctx, form.action, vals)
				reflected := ok && status >= 200 && status < 400 &&
					(ct == "" || isHTML(ct) || strings.Contains(ct, "javascript") || strings.Contains(ct, "xml")) &&
					strings.Contains(string(body), xssMarker) && !strings.Contains(string(baseBody), xssMarker)
				if reflected && !xssFound {
					recordWebFinding(sink, self, "high reflected-xss "+field.name, "reflected_xss",
						"POST field "+field.name+" reflected payload unescaped",
						"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.85)
					xssFound = true
				}
				if ok && !reflected && !storedChecked && status < 500 {
					storedChecked = true
					w.confirmStoredXSS(ctx, page, form.action, xssMarker, sink, self)
				}
			}
			if !sqliFound {
				vals := cloneValues(form.values)
				vals.Set(field.name, "falx'")
				body, _, _, _, ok := w.post(ctx, form.action, vals)
				if ok {
					lowerBody := strings.ToLower(string(body))
					for _, sig := range sqliErrors {
						if strings.Contains(lowerBody, sig) && !strings.Contains(lowerBase, sig) {
							recordWebFinding(sink, self, "high sql-injection "+field.name, "sql_injection",
								"POST field "+field.name+" produced database error signature "+strconvQuote(sig),
								"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.85)
							sqliFound = true
						}
					}
				}
			}
			if !sstiFound && strings.Contains(string(baseBody), "9359") == false {
				vals := cloneValues(form.values)
				payload := "falx{{1337*7}}"
				vals.Set(field.name, payload)
				body, status, _, _, ok := w.post(ctx, form.action, vals)
				if ok && status >= 200 && status < 500 && strings.Contains(string(body), "9359") {
					recordWebFinding(sink, self, "high ssti "+field.name, "ssti",
						"POST field "+field.name+" rendered arithmetic result 9359 for payload "+payload,
						"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.85)
					sstiFound = true
				}
			}
			if !cmdFound && (cmdFieldRe.MatchString(field.name) || cmdPathRe.MatchString(form.action)) {
				for _, payload := range []string{
					"127.0.0.1;echo falx;echo cmd",
					"127.0.0.1 & echo falx & echo cmd",
				} {
					vals := cloneValues(form.values)
					vals.Set(field.name, payload)
					body, status, _, _, ok := w.post(ctx, form.action, vals)
					if ok && status >= 200 && status < 500 && cmdEchoRe.Match(body) {
						recordWebFinding(sink, self, "high os-command-injection "+field.name, "os_command_injection",
							"POST field "+field.name+" echoed command output for payload "+payload,
							"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.85)
						cmdFound = true
						break
					}
				}
				if !cmdFound {
					cmdFound = w.probeBlindCommand(ctx, sink, self, func(payload string) (int, bool) {
						vals := cloneValues(form.values)
						vals.Set(field.name, payload)
						_, status, _, _, ok := w.post(ctx, form.action, vals)
						return status, ok
					}, "POST "+form.action, field.name)
				}
			}
			if !ssrfFound && ssrfParams[strings.ToLower(field.name)] {
				callback, wait, cleanup, ok := startSSRFProbe(form.action)
				if ok {
					vals := cloneValues(form.values)
					vals.Set(field.name, callback)
					_, _, _, _, posted := w.post(ctx, form.action, vals)
					if posted && wait(ctx) {
						recordWebFinding(sink, self, "high ssrf "+field.name, "ssrf",
							"POST field "+field.name+" fetched callback URL "+callback,
							"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.85)
						ssrfFound = true
					}
					cleanup()
				}
			}
		}
		if xmlPathRe.MatchString(form.action) {
			w.checkXXEAction(ctx, form.action, sink, self)
		}
		if i < 2 {
			w.checkMassAssignment(ctx, page, form, baseBody, sink, self)
		}
	}
}

// checkMassAssignment adds privileged-looking fields to a safe POST form with a
// unique marker and reports when the marker persists in a later read of the page
// or action, proving the extra properties were accepted.
func (w *WebVuln) checkMassAssignment(ctx context.Context, page *url.URL, form postForm, baseBody []byte, sink sources.Sink, self graph.Ref) {
	if !w.extraOnce("mass-assign:" + form.action) {
		return
	}
	marker := "falxma" + randomNonce()[:10]
	extras := []string{"role", "is_admin", "admin", "verified", "permissions", "owner_id"}
	vals := cloneValues(form.values)
	for _, k := range extras {
		if _, exists := vals[k]; !exists {
			vals.Set(k, marker)
		}
	}
	body, status, _, _, ok := w.post(ctx, form.action, vals)
	if !ok || status == 0 || status >= 500 {
		return
	}
	if strings.Contains(string(body), marker) && !strings.Contains(string(baseBody), marker) {
		recordWebFinding(sink, self, "medium mass-assignment "+strings.Join(extras, ","), "mass_assignment",
			"POST accepted extra privileged fields and echoed the unique marker",
			"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"'", 0.75)
		return
	}
	for _, target := range []string{page.String(), form.action} {
		got, st, ct, ok := w.get(ctx, target)
		if !ok || st < 200 || st >= 400 || (ct != "" && !isHTML(ct) && !strings.Contains(ct, "json")) {
			continue
		}
		if strings.Contains(string(got), marker) && !strings.Contains(string(baseBody), marker) {
			recordWebFinding(sink, self, "medium mass-assignment "+strings.Join(extras, ","), "mass_assignment",
				"privileged fields submitted to "+form.action+" persisted and appeared on re-fetch of "+target,
				"curl -sSk -X POST -d '"+vals.Encode()+"' '"+form.action+"' ; curl -sSk '"+target+"'", 0.8)
			return
		}
	}
}
