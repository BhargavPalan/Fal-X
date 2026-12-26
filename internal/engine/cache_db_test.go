package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestDBCommitterSourceCacheRoundTripAndExpiry(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	orgID, err := db.EnsureOrg(ctx, "cachetest", "cachetest")
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := db.WithOrg(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	c := NewDBCommitter(scoped, orgID, 0)

	payload := []byte(`{"entities":[{"type":"host","key":"a.example.com","display":"a.example.com"}],"facts":[],"edges":[]}`)
	if err := c.PutCached(ctx, "passive/ct", "host:a.example.com", time.Hour, payload); err != nil {
		t.Fatalf("PutCached: %v", err)
	}
	got, hit, err := c.GetCached(ctx, "passive/ct", "host:a.example.com")
	if err != nil {
		t.Fatalf("GetCached: %v", err)
	}
	var gotObj, wantObj any
	_ = json.Unmarshal(got, &gotObj)
	_ = json.Unmarshal(payload, &wantObj)
	if !hit || !reflect.DeepEqual(gotObj, wantObj) {
		t.Errorf("GetCached = %q hit=%v, want stored payload", got, hit)
	}
	if _, hit, _ := c.GetCached(ctx, "passive/ct", "host:missing.example.com"); hit {
		t.Error("unexpected cache hit for an unknown input")
	}
	// An expired entry is not returned, and a refresh replaces it.
	if err := c.PutCached(ctx, "passive/ct", "host:a.example.com", -time.Minute, payload); err != nil {
		t.Fatalf("PutCached expired: %v", err)
	}
	if _, hit, err := c.GetCached(ctx, "passive/ct", "host:a.example.com"); err != nil || hit {
		t.Errorf("expired entry returned hit=%v err=%v", hit, err)
	}
}
