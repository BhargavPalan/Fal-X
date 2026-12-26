package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/config"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

// reportLoader produces the report snapshot a request is answered from.
type reportLoader func(context.Context) (*graphReport, error)

// runServe exposes the organisation's graph and ranked findings over a read-only
// local HTTP API. It cannot change the graph or contact a target, and it serves
// only the organisation selected at startup so a request cannot ask for another
// tenant's data.
func runServe(ctx context.Context, args []string) error {
	fs := flagSet("serve")
	dsn := fs.String("dsn", "", "Postgres connection string (default $FALX_DSN)")
	org := fs.String("org", "", "organization slug to serve (default $FALX_ORG, then \"default\")")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (there is no authentication; keep it on localhost unless a proxy protects it)")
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
		Addr:              *addr,
		Handler:           newAPIHandler(load, config.Version),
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "only GET is supported")
			return
		}

		switch r.URL.Path {
		case "/healthz":
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version})
		case "/api/v1/report", "/api/v1/findings", "/api/v1/assets":
			rep, err := load(r.Context())
			if err != nil {
				logging.Warn("serve: load report: %v", err)
				writeAPIError(w, http.StatusInternalServerError, "could not load report")
				return
			}
			switch r.URL.Path {
			case "/api/v1/report":
				writeJSON(w, http.StatusOK, newJSONReport(rep))
			case "/api/v1/findings":
				items := rep.Findings
				if items == nil {
					items = []rankedItem{}
				}
				writeJSON(w, http.StatusOK, items)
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
