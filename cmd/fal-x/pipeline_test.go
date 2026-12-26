package main

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestRunMatchPassStoresMatchesForScannedSoftware(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	for _, tbl := range []string{"cve_nvd", "cve_kev_cisa", "cve"} {
		if _, err := db.SQL().ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		"INSERT INTO cve (cve_id) VALUES ('CVE-2021-41773')",
		`INSERT INTO cve_cpe (cve_id, config_seq, node_seq, match_seq, config_operator, node_operator,
			vulnerable, criteria, vendor, product, version)
		 VALUES ('CVE-2021-41773', 0, 0, 0, 'OR', 'OR', true, 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*',
			'apache', 'http_server', '2.4.49')`,
	} {
		if _, err := db.SQL().ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	slug := fmt.Sprintf("pipeline-%d", time.Now().UnixNano())
	orgID, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE slug = $1", slug) })
	scoped, _ := db.WithOrg(ctx, orgID)
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO entity (org_id, type, key, display) VALUES ($1, 'host', 'web.example.test', 'web.example.test')", orgID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO entity_fact (entity_id, key, value, source)
			SELECT id, 'server', 'Apache/2.4.49 (Ubuntu)', 'native/http' FROM entity WHERE key = 'web.example.test'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	runMatchPass(ctx, scoped, orgID)

	var n int
	if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT count(*) FROM match_result WHERE cve_id = 'CVE-2021-41773'").Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("match_result rows = %d, want 1 after the automatic match pass", n)
	}
}
