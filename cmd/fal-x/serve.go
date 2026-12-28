package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/config"
	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

// reportLoader produces the report snapshot a request is answered from.
type reportLoader func(context.Context) (*graphReport, error)

// triageUpdater applies one triage patch.
type triageUpdater func(context.Context, string, findings.TriagePatch) (findings.Finding, error)

// runServe exposes the organisation's graph and ranked findings over a read-only
// local HTTP API. It cannot change the graph or contact a target, and it serves
// only the organisation selected at startup so a request cannot ask for another
// tenant's data.
func runServe(ctx context.Context, args []string) error {
	fs := flagSet("serve")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug to serve (default $FALX_ORG, then \"default\")")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (there is no authentication; keep it on localhost unless a proxy protects it)")
	allowTriage := fs.Bool("allow-triage", false, "enable triage write-back from the embedded dashboard")
	if err := parseFlags(fs, "fal-x serve [--addr 127.0.0.1:8080] [--org slug] [flags]", args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return logging.Usagef("serve takes no arguments, got %q", fs.Arg(0))
	}

	db, err := openDB(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	slug := orgSlug(*org)
	id, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		return logging.Runtimef("%v", err)
	}
	load := func(ctx context.Context) (*graphReport, error) {
		return loadGraphReport(ctx, scoped, time.Now())
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: newAPIHandlerWithTriage(load, config.Version, func() triageUpdater {
			if !*allowTriage {
				return nil
			}
			return func(ctx context.Context, ref string, patch findings.TriagePatch) (findings.Finding, error) {
				var out findings.Finding
				err := scoped.InTx(ctx, func(tx *sql.Tx) error {
					var err error
					out, err = findings.ApplyTriage(ctx, tx, ref, patch)
					return err
				})
				return out, err
			}
		}()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	logging.Info("serve: listening on http://%s for org %s (read-only)", *addr, slug)

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return logging.Runtimef("%v", err)
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			return logging.Runtimef("%v", err)
		}
		return nil
	}
}

// apiError is the JSON error body, so a client never has to parse prose.
type apiError struct {
	Error string `json:"error"`
}

// newAPIHandler builds the read-only handler. The only methods accepted are GET,
// and the root report snapshot is read once per request so a long-running server
// reflects each new scan.
func newAPIHandler(load reportLoader, version string) http.Handler {
	return newAPIHandlerWithTriage(load, version, nil)
}

// newAPIHandlerWithTriage builds the API handler with an optional triage
// write-back endpoint used by the dashboard when --allow-triage is enabled.
func newAPIHandlerWithTriage(load reportLoader, version string, triage triageUpdater) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/findings/") && strings.HasSuffix(r.URL.Path, "/triage") {
			if triage == nil {
				writeAPIError(w, http.StatusMethodNotAllowed, "triage is disabled; start serve with --allow-triage")
				return
			}
			ref := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/findings/"), "/triage")
			if ref == "" || strings.Contains(ref, "/") {
				writeAPIError(w, http.StatusNotFound, "finding not found")
				return
			}
			var patch findings.TriagePatch
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&patch); err != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid triage JSON")
				return
			}
			out, err := triage(r.Context(), ref, patch)
			if err != nil {
				writeAPIError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "only GET is supported")
			return
		}

		switch {
		case r.URL.Path == "/" || r.URL.Path == "/ui":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(serveUIHTML())
		case r.URL.Path == "/healthz":
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
		case r.URL.Path == "/api/v1/report" || r.URL.Path == "/api/v1/findings" ||
			r.URL.Path == "/api/v1/assets" || r.URL.Path == "/api/v1/findings/detailed" ||
			r.URL.Path == "/api/v1/chains" || r.URL.Path == "/api/v1/stats" ||
			r.URL.Path == "/api/v1/trends" || strings.HasPrefix(r.URL.Path, "/api/v1/findings/"):
			rep, err := load(r.Context())
			if err != nil {
				logging.Warn("serve: load report: %v", err)
				writeAPIError(w, http.StatusInternalServerError, "could not load report")
				return
			}
			switch {
			case r.URL.Path == "/api/v1/report":
				writeJSON(w, http.StatusOK, newJSONReport(rep))
			case r.URL.Path == "/api/v1/findings":
				items := rep.Findings
				if items == nil {
					items = []rankedItem{}
				}
				writeJSON(w, http.StatusOK, items)
			case r.URL.Path == "/api/v1/findings/detailed":
				writeJSON(w, http.StatusOK, filterDetailedFindings(rep.Detailed, r))
			case r.URL.Path == "/api/v1/chains":
				chains := rep.Chains
				if chains == nil {
					chains = []findings.Chain{}
				}
				writeJSON(w, http.StatusOK, chains)
			case r.URL.Path == "/api/v1/stats":
				writeJSON(w, http.StatusOK, findings.ComputeStats(rep.Detailed, rep.Chains))
			case r.URL.Path == "/api/v1/trends":
				trends := rep.Trends
				if trends == nil {
					trends = []findings.Snapshot{}
				}
				writeJSON(w, http.StatusOK, trends)
			case strings.HasPrefix(r.URL.Path, "/api/v1/findings/"):
				ref := strings.TrimPrefix(r.URL.Path, "/api/v1/findings/")
				f, ok := lookupDetailed(rep.Detailed, ref)
				if !ok {
					writeAPIError(w, http.StatusNotFound, "finding not found")
					return
				}
				writeJSON(w, http.StatusOK, f)
			default:
				assets := rep.Assets
				if assets == nil {
					assets = []reportAsset{}
				}
				writeJSON(w, http.StatusOK, assets)
			}
		default:
			writeAPIError(w, http.StatusNotFound, "not found")
		}
	})
}

func filterDetailedFindings(all []findings.Finding, r *http.Request) []findings.Finding {
	q := r.URL.Query()
	filter := findings.Filter{
		Status: q.Get("status"), Severity: q.Get("severity"), Class: q.Get("class"),
		Asset: q.Get("asset"), Assignee: q.Get("assignee"), Source: q.Get("source"),
		Query: q.Get("q"), OpenOnly: q.Get("open") == "1" || q.Get("open") == "true",
	}
	out := make([]findings.Finding, 0, len(all))
	for _, f := range all {
		if filter.Match(f) {
			if c := q.Get("confidence"); c != "" && !strings.EqualFold(f.Confidence, c) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

func lookupDetailed(all []findings.Finding, ref string) (findings.Finding, bool) {
	var matches []findings.Finding
	for _, f := range all {
		if f.Fingerprint == ref || strings.HasPrefix(f.Fingerprint, ref) {
			matches = append(matches, f)
		}
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	return findings.Finding{}, false
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, apiError{Error: message})
}

// writeJSON writes one JSON response. Headers are set before the status so an
// error mid-encode can no longer claim a different content type.
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		http.Error(w, `{"error":"could not encode response"}`, http.StatusInternalServerError)
		return
	}
	b = append(b, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
