package native

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

type gqlField struct {
	Name string
	Args []struct {
		Name string
	}
	Type struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		OfType *struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ofType"`
	} `json:"type"`
}

type gqlIntrospection struct {
	Data struct {
		Schema struct {
			QueryType    *struct{ Fields []gqlField } `json:"queryType"`
			MutationType *struct{ Fields []gqlField } `json:"mutationType"`
			Types        []struct {
				Name   string `json:"name"`
				Fields []struct {
					Name string `json:"name"`
					Args []struct {
						Name string `json:"name"`
					} `json:"args"`
					Type struct {
						Kind   string `json:"kind"`
						Name   string `json:"name"`
						OfType *struct {
							Kind string `json:"kind"`
							Name string `json:"name"`
						} `json:"ofType"`
					} `json:"type"`
				} `json:"fields"`
			} `json:"types"`
		} `json:"__schema"`
	} `json:"data"`
}

const graphqlDeepQuery = `{"query":"{__schema{queryType{fields{name args{name} type{kind name ofType{kind name}}}} mutationType{fields{name args{name} type{kind name ofType{kind name}}}} types{name fields{name args{name} type{kind name ofType{kind name}}}}}}"}`

var graphqlSensitiveFieldRe = regexp.MustCompile(`(?i)(user|admin|account|profile|order|payment|invoice|secret|token|role|me|private|internal|audit|setting|credential)`)

// probeGraphQLDeep inspects the introspected schema: flags exposed mutations,
// tests sensitive zero-argument queries for missing authentication and checks
// whether alias batching and bounded deep queries are accepted.
func (w *WebSpec) probeGraphQLDeep(ctx context.Context, endpoint string, sink sources.Sink, self graph.Ref) {
	body, status := w.reqNoAuth(endpoint, graphqlDeepQuery)
	if status != http.StatusOK {
		body, status = w.req(ctx, http.MethodPost, endpoint, graphqlDeepQuery)
		if status != http.StatusOK {
			return
		}
	}
	var schema gqlIntrospection
	if json.Unmarshal(body, &schema) != nil || schema.Data.Schema.QueryType == nil {
		return
	}
	var queryFields, mutationFields []gqlField
	if schema.Data.Schema.QueryType != nil {
		queryFields = schema.Data.Schema.QueryType.Fields
	}
	if schema.Data.Schema.MutationType != nil {
		mutationFields = schema.Data.Schema.MutationType.Fields
	}
	if len(mutationFields) > 0 {
		names := make([]string, 0, len(mutationFields))
		for _, f := range mutationFields {
			names = append(names, f.Name)
		}
		sort.Strings(names)
		if len(names) > 8 {
			names = names[:8]
		}
		recordWebFinding(sink, self, "medium graphql-mutations-exposed", "graphql_mutations",
			"introspection exposed mutation fields: "+strings.Join(names, ", ")+" (mutations were not invoked)",
			"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+graphqlDeepQuery+"' '"+endpoint+"'", 0.75)
	}

	// Missing authentication on sensitive zero-argument query fields.
	if authConfigured(ctx) {
		tested := 0
		for _, f := range queryFields {
			if tested >= 6 {
				break
			}
			if len(f.Args) > 0 || !graphqlSensitiveFieldRe.MatchString(f.Name) {
				continue
			}
			tested++
			q, _ := json.Marshal(map[string]string{"query": "{ " + f.Name + " }"})
			authedBody, authedStatus := w.req(ctx, http.MethodPost, endpoint, string(q))
			if authedStatus != http.StatusOK || !graphqlResponseHasData(authedBody) {
				continue
			}
			unauthBody, unauthStatus := w.reqNoAuth(endpoint, string(q))
			if unauthStatus == http.StatusOK && graphqlResponseHasData(unauthBody) {
				recordWebFinding(sink, self, "high graphql-unauthenticated-query "+f.Name, "graphql_missing_auth",
					"query { "+f.Name+" } returned data without authentication",
					"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+string(q)+"' '"+endpoint+"'", 0.85)
				break
			}
		}
	}
	if len(queryFields) > 0 {
		w.probeGraphQLDepth(ctx, endpoint, queryFields, schema, sink, self)
	}
	w.probeGraphQLAliasing(ctx, endpoint, sink, self)
	w.probeGraphQLArguments(ctx, endpoint, queryFields, sink, self)
}

func graphqlResponseHasData(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body))
	if !strings.Contains(lower, `"data"`) || strings.Contains(lower, `"errors"`) {
		return false
	}
	var v struct {
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal(body, &v) != nil || len(v.Data) == 0 {
		return false
	}
	for _, val := range v.Data {
		if val != nil {
			return true
		}
	}
	return false
}

// probeGraphQLDepth follows object-returning zero-argument fields from the root
// schema up to a bounded depth and reports acceptance when the query succeeds.
func (w *WebSpec) probeGraphQLDepth(ctx context.Context, endpoint string, queryFields []gqlField, schema gqlIntrospection, sink sources.Sink, self graph.Ref) {
	type fieldInfo struct {
		name string
		args int
		ret  string
	}
	byType := map[string][]fieldInfo{}
	for _, t := range schema.Data.Schema.Types {
		if t.Fields == nil {
			continue
		}
		var fs []fieldInfo
		for _, f := range t.Fields {
			ret := ""
			if f.Type.Kind == "OBJECT" || f.Type.Kind == "INTERFACE" {
				ret = f.Type.Name
			} else if f.Type.OfType != nil && (f.Type.OfType.Kind == "OBJECT" || f.Type.OfType.Kind == "INTERFACE") {
				ret = f.Type.OfType.Name
			}
			fs = append(fs, fieldInfo{name: f.Name, args: len(f.Args), ret: ret})
		}
		byType[t.Name] = fs
	}
	// Find a root field returning an object and build a nested selection chain.
	var rootName, rootType string
	for _, f := range queryFields {
		if len(f.Args) != 0 {
			continue
		}
		for _, t := range schema.Data.Schema.Types {
			if t.Name == "Query" {
				continue
			}
			if len(byType[t.Name]) == 0 {
				continue
			}
			// Match by scanning the Query type fields for the return name.
			for _, qf := range byType["Query"] {
				if qf.name == f.Name && qf.ret != "" && len(byType[qf.ret]) > 0 {
					rootName, rootType = f.Name, qf.ret
					break
				}
			}
			if rootName != "" {
				break
			}
		}
		if rootName != "" {
			break
		}
	}
	if rootName == "" || rootType == "" {
		return
	}
	selection := "__typename"
	depth := 0
	cur := rootType
	seenTypes := map[string]bool{cur: true}
	for depth < 5 {
		next, nextType := "", ""
		for _, f := range byType[cur] {
			if f.args != 0 || f.ret == "" || seenTypes[f.ret] {
				continue
			}
			next, nextType = f.name, f.ret
			break
		}
		if next == "" {
			break
		}
		selection = next + " { " + selection + " }"
		seenTypes[nextType] = true
		cur = nextType
		depth++
	}
	if depth < 2 {
		return
	}
	query := "{ " + rootName + " { " + selection + " } }"
	raw, _ := json.Marshal(map[string]string{"query": query})
	body, status := w.req(ctx, http.MethodPost, endpoint, string(raw))
	if status == http.StatusOK && graphqlResponseHasData(body) {
		recordWebFinding(sink, self, "low graphql-deep-query-accepted", "graphql_deep_query",
			"nested query of depth "+strconv.Itoa(depth)+" was accepted",
			"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+string(raw)+"' '"+endpoint+"'", 0.7)
	}
}

// probeGraphQLAliasing checks whether a query repeating the same field under
// many aliases is accepted, which enables resource-exhaustion amplification.
func (w *WebSpec) probeGraphQLAliasing(ctx context.Context, endpoint string, sink sources.Sink, self graph.Ref) {
	var b strings.Builder
	b.WriteString("{ ")
	for i := range 10 {
		b.WriteString("a")
		b.WriteByte(byte('0' + i%10))
		b.WriteString(":__typename ")
	}
	b.WriteString("}")
	raw, _ := json.Marshal(map[string]string{"query": b.String()})
	body, status := w.req(ctx, http.MethodPost, endpoint, string(raw))
	if status == http.StatusOK && graphqlResponseHasData(body) {
		recordWebFinding(sink, self, "low graphql-alias-batching-accepted", "graphql_alias_batching",
			"ten aliased __typename fields were accepted in one query",
			"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+string(raw)+"' '"+endpoint+"'", 0.7)
	}
}

// reqNoAuth sends a JSON POST with no session credentials.
func (w *WebSpec) reqNoAuth(rawURL, reqBody string) ([]byte, int) {
	reqCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, rawURL, strings.NewReader(reqBody))
	if err != nil {
		return nil, 0
	}
	req.Header.Set("User-Agent", "fal-x")
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	return readBounded(resp.Body, 512<<10), resp.StatusCode
}

func gqlSelection(f gqlField) string {
	kind := f.Type.Kind
	if kind == "" && f.Type.OfType != nil {
		kind = f.Type.OfType.Kind
	}
	if kind == "OBJECT" || kind == "INTERFACE" || kind == "UNION" {
		return " { __typename }"
	}
	return ""
}

func gqlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (w *WebSpec) probeGraphQLArguments(ctx context.Context, endpoint string, queryFields []gqlField, sink sources.Sink, self graph.Ref) {
	type argTarget struct {
		field string
		arg   string
		sel   string
	}
	var targets []argTarget
	for _, f := range queryFields {
		if len(f.Args) == 0 {
			continue
		}
		for _, arg := range f.Args {
			if arg.Name == "" {
				continue
			}
			targets = append(targets, argTarget{field: f.Name, arg: arg.Name, sel: gqlSelection(f)})
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].field == targets[j].field {
			return targets[i].arg < targets[j].arg
		}
		return targets[i].field < targets[j].field
	})
	if len(targets) > 12 {
		targets = targets[:12]
	}
	for _, t := range targets {
		build := func(value string) string {
			return "{ " + t.field + "(" + t.arg + ":" + value + ")" + t.sel + " }"
		}
		baseQuery := build(gqlString("test"))
		raw, _ := json.Marshal(map[string]string{"query": baseQuery})
		baseBody, baseStatus := w.req(ctx, http.MethodPost, endpoint, string(raw))
		if baseStatus != http.StatusOK || !graphqlResponseHasData(baseBody) {
			continue
		}
		probes := []struct {
			value string
			check func(string) (string, string, bool)
		}{
			{"falx'", func(body string) (string, string, bool) {
				lower := strings.ToLower(body)
				for _, sig := range sqliErrors {
					if strings.Contains(lower, sig) {
						return "high sql-injection " + t.field + "(" + t.arg + ")", "sql_injection", true
					}
				}
				return "", "", false
			}},
			{"falx{{1337*7}}", func(body string) (string, string, bool) {
				if strings.Contains(body, "9359") {
					return "high ssti " + t.field + "(" + t.arg + ")", "ssti", true
				}
				return "", "", false
			}},
			{xssMarker, func(body string) (string, string, bool) {
				if strings.Contains(body, xssMarker) {
					return "high reflected-xss " + t.field + "(" + t.arg + ")", "reflected_xss", true
				}
				return "", "", false
			}},
		}
		for _, probe := range probes {
			q := build(gqlString(probe.value))
			raw, _ := json.Marshal(map[string]string{"query": q})
			body, status := w.req(ctx, http.MethodPost, endpoint, string(raw))
			if status == 0 {
				continue
			}
			if finding, exposure, ok := probe.check(string(body)); ok {
				recordWebFinding(sink, self, finding, exposure,
					"GraphQL argument "+t.arg+" on "+t.field+" produced a "+exposure+" signature",
					"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+string(raw)+"' '"+endpoint+"'", 0.85)
			}
		}
		if ssrfParams[strings.ToLower(t.arg)] {
			callback, wait, cleanup, ok := startSSRFProbe(endpoint)
			if ok {
				q := build(gqlString(callback))
				raw, _ := json.Marshal(map[string]string{"query": q})
				_, _ = w.req(ctx, http.MethodPost, endpoint, string(raw))
				if wait(ctx) {
					recordWebFinding(sink, self, "high ssrf "+t.field+"("+t.arg+")", "ssrf",
						"GraphQL argument "+t.arg+" triggered an outbound callback to "+callback,
						"curl -sSk -X POST -H 'Content-Type: application/json' --data '"+string(raw)+"' '"+endpoint+"'", 0.85)
				}
				cleanup()
			}
		}
	}
}
