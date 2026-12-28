package verify

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/findings"
	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

// fakeChecker scripts the network so Run is exercised without live DNS or HTTP.
type fakeChecker struct {
	resolves map[string]bool // a host absent from the map does not resolve (NXDOMAIN)
	gets     map[string]fakeResp
}

type fakeResp struct {
	body    []byte
	status  int
	reached bool
}

func (f fakeChecker) Get(_ context.Context, rawURL string) ([]byte, int, bool) {
	r, ok := f.gets[rawURL]
	if !ok {
		return nil, 0, false
	}
	return r.body, r.status, r.reached
}

func (f fakeChecker) Resolves(_ context.Context, host string) (bool, error) {
	return f.resolves[host], nil
}

type fakeReplayChecker struct {
	fakeChecker
	body   []byte
	status int
}

func (f fakeReplayChecker) Request(_ context.Context, _, _ string, _ map[string]string, _ []byte) ([]byte, int, http.Header, bool) {
	if f.status == 0 {
		return nil, 0, nil, false
	}
	return f.body, f.status, http.Header{}, true
}

func TestVerifyReplayAndLifecycleFixedRegressed(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	slug := fmt.Sprintf("verify-life-%d", time.Now().UnixNano())
	orgID, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE slug = $1", slug) })
	scoped, _ := db.WithOrg(ctx, orgID)

	asset := "https://app.example.test/search?q=x"
	value := "high reflected-xss q"
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		u, err := graph.Resolve(ctx, tx, orgID, graph.TypeURL, asset, asset, 1)
		if err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, u, "finding", value, "native/webvuln", false, 0.9, 0); err != nil {
			return err
		}
		return graph.AddFact(ctx, tx, u, "reproduction", value+" | curl -sSk '"+asset+"'", "native/webvuln", false, 0.9, 0)
	}); err != nil {
		t.Fatal(err)
	}
	marker := `falx92"><svg/onload=alert(1)>`
	check := func(body string) Verdict {
		t.Helper()
		chk := fakeReplayChecker{body: []byte(body), status: 200}
		sum, err := Run(ctx, scoped, orgID, chk)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Confirmed+sum.Refuted+sum.Inconclusive == 0 {
			t.Fatal("expected at least one replay candidate")
		}
		if sum.Confirmed == 1 {
			return Confirmed
		}
		if sum.Refuted == 1 {
			return Refuted
		}
		return Inconclusive
	}
	statusOf := func() string {
		t.Helper()
		var st string
		if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
			all, err := findings.List(ctx, tx)
			if err != nil {
				return err
			}
			for _, f := range all {
				if f.Value == value {
					st = f.Status
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if check("<html><body>"+marker+"</body></html>") != Confirmed {
		t.Fatal("expected confirmation on reflected marker")
	}
	if st := statusOf(); st != findings.StatusConfirmed {
		t.Errorf("status after confirmed = %q, want confirmed", st)
	}
	if check("<html><body>&lt;svg&gt;</body></html>") != Refuted {
		t.Fatal("expected refutation when marker is gone")
	}
	if st := statusOf(); st != findings.StatusFixed {
		t.Errorf("status after refuted = %q, want fixed", st)
	}
	if check("<html><body>"+marker+"</body></html>") != Confirmed {
		t.Fatal("expected re-confirmation")
	}
	if st := statusOf(); st != findings.StatusRegressed {
		t.Errorf("status after reappearance = %q, want regressed", st)
	}
}

func TestVerifyConfirmsTakeoverAndExposedFile(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	slug := fmt.Sprintf("verify-%d", time.Now().UnixNano())
	orgID, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE slug = $1", slug) })

	scoped, _ := db.WithOrg(ctx, orgID)

	// A host dangling onto an unclaimed Heroku app, and a served .git/config.
	gitURL := "http://web.example.com/.git/config"
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		host, err := graph.Resolve(ctx, tx, orgID, graph.TypeHost, "gone.example.com", "gone.example.com", 0)
		if err != nil {
			return err
		}
		if err := graph.AddFact(ctx, tx, host, "cname", "abandoned.herokuapp.com", "native/dns", false, 1, 0); err != nil {
			return err
		}
		_, err = graph.Resolve(ctx, tx, orgID, graph.TypeURL, gitURL, gitURL, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	chk := fakeChecker{
		resolves: map[string]bool{}, // abandoned.herokuapp.com is absent, so it does not resolve
		gets: map[string]fakeResp{
			gitURL: {body: []byte("[core]\n\trepositoryformatversion = 0"), status: 200, reached: true},
		},
	}
	sum, err := Run(ctx, scoped, orgID, chk)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Confirmed != 2 || sum.Refuted != 0 {
		t.Errorf("summary = %+v, want 2 confirmed and 0 refuted", sum)
	}

	// Read back the verification facts and the re-asserted confirmed finding.
	verdicts := map[string]string{} // entity key -> verification value
	var confirmedTakeover bool
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT e.key, f.value FROM entity_fact f JOIN entity e ON e.id = f.entity_id
			WHERE f.key = 'verification'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			verdicts[k] = v
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM entity_fact f JOIN entity e ON e.id = f.entity_id
			WHERE e.key = 'gone.example.com' AND f.key = 'finding'
			AND f.value LIKE 'critical subdomain-takeover-confirmed%')`).Scan(&confirmedTakeover)
	}); err != nil {
		t.Fatal(err)
	}

	if v := verdicts["gone.example.com"]; !strings.HasPrefix(v, "confirmed takeover") {
		t.Errorf("host verification = %q, want it to start with 'confirmed takeover'", v)
	}
	if v := verdicts[gitURL]; !strings.HasPrefix(v, "confirmed exposed_git") {
		t.Errorf("url verification = %q, want it to start with 'confirmed exposed_git'", v)
	}
	if !confirmedTakeover {
		t.Error("expected a re-asserted 'critical subdomain-takeover-confirmed' finding on the host")
	}
}
