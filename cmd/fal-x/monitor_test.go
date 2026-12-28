package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPostChatWebhookPayloadKeys(t *testing.T) {
	for field, want := range map[string]string{"text": "slack", "content": "discord"} {
		var got map[string]string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&got)
			w.WriteHeader(http.StatusNoContent)
		}))
		err := postChatWebhook(context.Background(), srv.Client(), srv.URL, field, want)
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if got[field] != want {
			t.Errorf("%s payload = %+v", field, got)
		}
	}
}
