package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPCheckerReadsSelfSignedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[core]\n"))
	}))
	defer srv.Close()
	body, status, reached := NewHTTPChecker().Get(context.Background(), srv.URL+"/.git/config")
	if !reached || status != http.StatusOK || string(body) != "[core]\n" {
		t.Errorf("Get on self-signed TLS = reached=%v status=%d body=%q", reached, status, body)
	}
}
