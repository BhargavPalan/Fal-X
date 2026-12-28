package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/logging"
)

func serveGET(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServeHealthz(t *testing.T) {
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		t.Error("health check should not load the report")
		return nil, nil
	}, "0.0.0-test")
	rec := serveGET(t, h, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if body["status"] != "ok" || body["version"] != "0.0.0-test" {
		t.Errorf("health body = %v", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type = %q", ct)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("security headers missing: %v", rec.Header())
	}
}

func TestServeEndpointsReturnReportData(t *testing.T) {
	calls := 0
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		calls++
		return sampleReport(), nil
	}, "test")

	rec := serveGET(t, h, http.MethodGet, "/api/v1/report")
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/report status = %d: %s", rec.Code, rec.Body.String())
	}
	var rep jsonReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, rec.Body.String())
	}
	if rep.Counts["host"] != 2 || len(rep.Assets) != 4 || len(rep.Findings) != 4 {
		t.Errorf("report shape wrong: counts=%v assets=%d findings=%d", rep.Counts, len(rep.Assets), len(rep.Findings))
	}

	rec = serveGET(t, h, http.MethodGet, "/api/v1/findings")
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/findings status = %d", rec.Code)
	}
	var findings []rankedItem
	if err := json.Unmarshal(rec.Body.Bytes(), &findings); err != nil {
		t.Fatalf("findings are not JSON: %v\n%s", err, rec.Body.String())
	}
	if len(findings) != 4 || findings[0].Decision != "Act" || len(findings[0].Why) == 0 {
		t.Errorf("findings payload wrong: %+v", findings)
	}

	rec = serveGET(t, h, http.MethodGet, "/api/v1/assets")
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/assets status = %d", rec.Code)
	}
	var assets []reportAsset
	if err := json.Unmarshal(rec.Body.Bytes(), &assets); err != nil {
		t.Fatalf("assets are not JSON: %v\n%s", err, rec.Body.String())
	}
	if len(assets) != 4 {
		t.Errorf("assets = %d, want 4", len(assets))
	}
	// The report is read once per request so a running server sees new scans.
	if calls != 3 {
		t.Errorf("loader called %d times, want 3", calls)
	}
}

func TestServeUIAndTrendsEndpoints(t *testing.T) {
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		rep := sampleReport()
		rep.Trends = []findings.Snapshot{{CapturedAt: reportWhen, Stats: findings.Stats{Total: 2, Active: 1}}}
		return rep, nil
	}, "test")
	rec := serveGET(t, h, http.MethodGet, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("UI status=%d content-type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), "Fal-X") || !strings.Contains(rec.Body.String(), "/api/v1/findings/detailed") {
		t.Errorf("UI page missing expected dashboard content")
	}
	if rec := serveGET(t, h, http.MethodGet, "/ui"); rec.Code != http.StatusOK {
		t.Errorf("/ui status = %d", rec.Code)
	}
	rec = serveGET(t, h, http.MethodGet, "/api/v1/trends")
	if rec.Code != http.StatusOK {
		t.Fatalf("trends status = %d", rec.Code)
	}
	var trends []findings.Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &trends); err != nil || len(trends) != 1 || trends[0].Stats.Total != 2 {
		t.Errorf("trends = %+v (%v)", trends, err)
	}
}

func TestServeEmptyCollectionsEncodeAsArrays(t *testing.T) {
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		return newGraphReport(nil, nil, nil, reportWhen), nil
	}, "test")
	for _, path := range []string{"/api/v1/findings", "/api/v1/assets"} {
		rec := serveGET(t, h, http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
		if strings.TrimSpace(rec.Body.String()) != "[]" {
			t.Errorf("%s body = %q, want []", path, rec.Body.String())
		}
	}
}

func TestServeRejectsWritesAndUnknownPaths(t *testing.T) {
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		return sampleReport(), nil
	}, "test")

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		rec := serveGET(t, h, method, "/api/v1/report")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/report status = %d, want 405", method, rec.Code)
		}
		if rec.Header().Get("Allow") != "GET" {
			t.Errorf("%s Allow header = %q, want GET", method, rec.Header().Get("Allow"))
		}
		var e apiError
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error == "" {
			t.Errorf("%s error body = %q", method, rec.Body.String())
		}
	}

	rec := serveGET(t, h, http.MethodGet, "/api/v1/does-not-exist")
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", rec.Code)
	}
	var e apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error == "" {
		t.Errorf("404 body = %q", rec.Body.String())
	}
}

func TestServeDoesNotLeakInternalErrors(t *testing.T) {
	h := newAPIHandler(func(context.Context) (*graphReport, error) {
		return nil, errors.New("postgres password=hunter2 connection refused")
	}, "test")
	rec := serveGET(t, h, http.MethodGet, "/api/v1/report")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "hunter2") || strings.Contains(rec.Body.String(), "postgres") {
		t.Errorf("internal error leaked to the client: %s", rec.Body.String())
	}
	var e apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error == "" {
		t.Errorf("error body = %q", rec.Body.String())
	}
}

func TestServeCommandValidation(t *testing.T) {
	t.Setenv("FALX_DSN", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("PGDSN", "")

	if err := runSubcommand(t, "serve", []string{"extra"}); exitCode(err) != logging.StatusUsage {
		t.Errorf("an unexpected argument: exit %d (%v)", exitCode(err), err)
	}
	err := runSubcommand(t, "serve", nil)
	if exitCode(err) != logging.StatusUsage || !strings.Contains(err.Error(), "FALX_DSN") {
		t.Errorf("serve without a DSN: %v", err)
	}
	if err := runSubcommand(t, "serve", []string{"--help"}); !errors.Is(err, errHelp) {
		t.Errorf("serve --help returned %v", err)
	}
}

func TestServeTriageWriteBackOptIn(t *testing.T) {
	var gotRef string
	var gotPatch findings.TriagePatch
	h := newAPIHandlerWithTriage(func(context.Context) (*graphReport, error) {
		return sampleReport(), nil
	}, "test", func(_ context.Context, ref string, patch findings.TriagePatch) (findings.Finding, error) {
		gotRef = ref
		gotPatch = patch
		status := findings.StatusFixed
		if patch.Status != nil {
			status = *patch.Status
		}
		return findings.Finding{Fingerprint: ref, Status: status}, nil
	})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/abc123/triage", strings.NewReader(`{"status":"fixed"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("triage status = %d body=%s", rec.Code, rec.Body.String())
	}
	if gotRef != "abc123" || gotPatch.Status == nil || *gotPatch.Status != findings.StatusFixed {
		t.Errorf("triage ref=%q patch=%+v", gotRef, gotPatch)
	}
	readOnly := newAPIHandler(func(context.Context) (*graphReport, error) { return sampleReport(), nil }, "test")
	rec = httptest.NewRecorder()
	readOnly.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/abc/triage", strings.NewReader(`{}`)))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("read-only triage status = %d, want 405", rec.Code)
	}
}
