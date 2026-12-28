package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestLoadMigrations checks the embedded set without needing a database.
//
// Every migration must have both directions. A migration that cannot be rolled
// back leaves a failed deployment unrecoverable without a manual restore, so it
// is a build-time error rather than something to discover in production.
func TestLoadMigrations(t *testing.T) {
	ms, err := LoadMigrations()
	if err != nil {
		t.Fatalf("LoadMigrations: %v", err)
	}
	if len(ms) == 0 {
		t.Fatal("no migrations embedded")
	}

	seen := map[int]bool{}
	for i, m := range ms {
		if m.Version <= 0 {
			t.Errorf("migration %d: version must be positive", i)
		}
		if m.Name == "" {
			t.Errorf("migration %04d: empty name", m.Version)
		}
		if strings.TrimSpace(m.Up) == "" {
			t.Errorf("migration %04d_%s: empty up body", m.Version, m.Name)
		}
		if strings.TrimSpace(m.Down) == "" {
			t.Errorf("migration %04d_%s: empty down body", m.Version, m.Name)
		}
		if seen[m.Version] {
			t.Errorf("duplicate version %04d", m.Version)
		}
		seen[m.Version] = true

		if i > 0 && m.Version <= ms[i-1].Version {
			t.Errorf("migrations out of order: %04d after %04d", m.Version, ms[i-1].Version)
		}
	}
}

// TestChecksumNormalisesLineEndings pins the behaviour that keeps the drift
// check from firing on a CRLF checkout.
func TestChecksumNormalisesLineEndings(t *testing.T) {
	lf := "CREATE TABLE a (id int);\nCREATE TABLE b (id int);\n"
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	trailing := "CREATE TABLE a (id int);   \nCREATE TABLE b (id int);\t\n"

	if got, want := checksum(crlf), checksum(lf); got != want {
		t.Errorf("line endings changed the checksum: %s vs %s", got, want)
	}
	if got, want := checksum(trailing), checksum(lf); got != want {
		t.Errorf("trailing whitespace changed the checksum: %s vs %s", got, want)
	}
	if checksum(lf) == checksum("CREATE TABLE a (id int);\n") {
		t.Error("different bodies produced the same checksum")
	}
}

// integrationDSN is the opt-in switch for database-backed tests.
//
// Only FALX_TEST_DSN is consulted, never FALX_DSN/DATABASE_URL: those point at the
// operator's real database, and the migration tests roll the schema back to zero.
// A test run must therefore never pick them up implicitly.
func integrationDSN() string {
	return strings.TrimSpace(os.Getenv("FALX_TEST_DSN"))
}

// testDSN returns the DSN for integration tests, or skips.
//
// Integration tests are opt-in through FALX_TEST_DSN so `go test ./...` works
// on a machine with no Postgres. The CI job sets it. Short mode never touches a
// database, so `go test -short ./...` is safe even where FALX_TEST_DSN is set.
func testDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping database integration test in short mode")
	}
	if v := integrationDSN(); v != "" {
		return v
	}
	t.Skip("set FALX_TEST_DSN to run database integration tests")
	return ""
}

// TestIntegrationDSNIsExplicitOptIn pins that a developer's FALX_DSN (which may point
// at a real database) never enables the destructive migration tests. Only
// FALX_TEST_DSN opts in.
func TestIntegrationDSNIsExplicitOptIn(t *testing.T) {
	t.Setenv("FALX_TEST_DSN", "")
	t.Setenv("FALX_DSN", "postgres://falx:falx@127.0.0.1:5432/production?sslmode=disable")
	t.Setenv("DATABASE_URL", "postgres://falx:falx@127.0.0.1:5432/production?sslmode=disable")
	t.Setenv("PGDSN", "postgres://falx:falx@127.0.0.1:5432/production?sslmode=disable")
	if got := integrationDSN(); got != "" {
		t.Errorf("integrationDSN() = %q with only FALX_DSN/DATABASE_URL set, want empty", got)
	}
	t.Setenv("FALX_TEST_DSN", " postgres://falx:falx@127.0.0.1:5432/falx_test?sslmode=disable ")
	if got, want := integrationDSN(), "postgres://falx:falx@127.0.0.1:5432/falx_test?sslmode=disable"; got != want { //nolint:gosec // test-only DSN
		t.Errorf("integrationDSN() = %q, want %q", got, want)
	}
}

// newTestDB opens a connection and confirms the server actually serves a
// connection, not just accepts the socket.
func newTestDB(t *testing.T) *DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	db, err := Open(ctx, DefaultOptions(testDSN(t)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// Go runs test packages in parallel and they share this one database, while
	// some tests here tear the whole schema down. Hold a database-wide advisory
	// lock for the life of the test so nothing else runs against a schema that is
	// being dropped.
	lock, err := db.SQL().Conn(ctx)
	if err != nil {
		t.Fatalf("lock connection: %v", err)
	}
	if _, err := lock.ExecContext(ctx, "SELECT pg_advisory_lock($1)", testLockKey); err != nil {
		t.Fatalf("advisory lock: %v", err)
	}
	t.Cleanup(func() {
		_, _ = lock.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", testLockKey)
		_ = lock.Close()
	})
	return db
}

// testLockKey is the advisory lock every database test takes. internal/storetest
// takes the same value for the same reason.
const testLockKey = 7263001

// TestMigrateAppliesAndRollsBack is the schema gate: every migration
// applies to an empty database, reverts cleanly, and re-applies.
func TestMigrateAppliesAndRollsBack(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	db := newTestDB(t)
	ctx := context.Background()

	// Start from empty regardless of the database's current state, so the test
	// is order independent when run against a shared instance.
	if _, err := db.Rollback(ctx, 0); err != nil {
		t.Fatalf("initial rollback: %v", err)
	}

	applied, err := db.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	ms, err := LoadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if applied != len(ms) {
		t.Errorf("applied %d migrations, want %d", applied, len(ms))
	}

	status, err := db.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	for _, st := range status {
		if !st.Applied {
			t.Errorf("migration %04d_%s reported not applied after Migrate", st.Version, st.Name)
		}
		if st.Drift {
			t.Errorf("migration %04d_%s reports drift immediately after apply", st.Version, st.Name)
		}
		if st.SchemaDrift {
			t.Errorf("migration %04d_%s reports schema drift immediately after apply", st.Version, st.Name)
		}
	}

	// Tables the core migration must create.
	for _, want := range []string{
		"org", "app_user", "run",
		"entity", "entity_edge", "entity_fact", "source_cache",
		"match_result", "finding_triage", "scan_session", "exploit_attempt", "finding_snapshot", "ticket_link",
		"schema_migration",
	} {
		var n int
		err := db.SQL().QueryRowContext(ctx,
			"SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name=$1",
			want).Scan(&n)
		if err != nil {
			t.Fatalf("check table %s: %v", want, err)
		}
		if n != 1 {
			t.Errorf("table %s: found %d, want 1", want, n)
		}
	}

	// Row-level security must be enabled on every tenant-scoped table.
	var policies int
	// One policy per tenant-scoped table: org itself is deliberately not
	// covered, since a session must be able to look up its own org row before
	// it has an org id.
	wantPolicies := 12
	if err := db.SQL().QueryRowContext(ctx,
		"SELECT count(*) FROM pg_policies WHERE schemaname='public'").Scan(&policies); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	if policies != wantPolicies {
		t.Errorf("row-level security policies: got %d, want %d", policies, wantPolicies)
	}

	// Every table except the deliberately global ones (org, the schema ledger, and
	// the vulnerability reference data, which is the same for every tenant) must
	// have RLS
	// switched on and forced. A table with no policy is silently readable by every
	// tenant, which is the exact failure this layer exists to prevent. The list is
	// derived from the database rather than written out, because a hand-written
	// list is how run_stage was missed: a new table is checked without anyone
	// remembering to add it here.
	rows, err := db.SQL().QueryContext(ctx, `
		SELECT relname, relrowsecurity, relforcerowsecurity
		FROM pg_class
		WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
		  AND relname NOT IN ('org', 'schema_fingerprint', 'schema_migration',
		                      'cve', 'cve_kev_cisa', 'cve_epss', 'cve_nvd', 'source_watermark',
		                      'osv_advisory', 'osv_affected', 'cve_alias', 'cve_cpe')
		ORDER BY relname`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var name string
		var enabled, forced bool
		if err := rows.Scan(&name, &enabled, &forced); err != nil {
			t.Fatal(err)
		}
		checked++
		if !enabled {
			t.Errorf("table %s has row-level security disabled", name)
		}
		if !forced {
			t.Errorf("table %s does not FORCE row-level security, so its owner bypasses it", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if checked != 12 {
		t.Errorf("checked %d tenant tables, want 12", checked)
	}

	reverted, err := db.Rollback(ctx, 0)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if reverted != len(ms) {
		t.Errorf("reverted %d, want %d", reverted, len(ms))
	}

	var left int
	if err := db.SQL().QueryRowContext(ctx,
		"SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name <> 'schema_migration'").
		Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("rollback left %d tables behind", left)
	}

	// Re-apply so the database is left in a usable state.
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatalf("re-Migrate: %v", err)
	}
}

// TestMigrateIsIdempotent pins that a second Migrate applies nothing.
func TestMigrateIsIdempotent(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	db := newTestDB(t)
	ctx := context.Background()

	if _, err := db.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	applied, err := db.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if applied != 0 {
		t.Errorf("second Migrate applied %d migrations, want 0", applied)
	}
}

// TestSchemaFingerprintDetectsOutOfBandChange is the guard on tenant
// isolation.
//
// The ledger checksums only notice a migration file being edited after the
// fact. These cases change the live database directly, which is the change that
// matters: each one removes a row-level security policy or flag, and if that
// went unnoticed then one organisation could read another's rows while every
// migration still reported itself as applied.
func TestSchemaFingerprintDetectsOutOfBandChange(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	cases := []struct {
		name   string
		tamper string
		// restore is a list rather than a single statement so each case can be
		// made idempotent. The subtest restores in the middle to prove the
		// check is not a one-way alarm, then the cleanup restores again; a
		// restore that fails the second time would mask the real result.
		restore []string
	}{
		{
			name:   "dropped policy",
			tamper: "DROP POLICY entity_rls ON entity",
			restore: []string{
				"DROP POLICY IF EXISTS entity_rls ON entity",
				"CREATE POLICY entity_rls ON entity USING (org_id = current_org_id())",
			},
		},
		{
			name:    "disabled row level security",
			tamper:  "ALTER TABLE entity DISABLE ROW LEVEL SECURITY",
			restore: []string{"ALTER TABLE entity ENABLE ROW LEVEL SECURITY"},
		},
		{
			name:    "cleared force flag",
			tamper:  "ALTER TABLE run NO FORCE ROW LEVEL SECURITY",
			restore: []string{"ALTER TABLE run FORCE ROW LEVEL SECURITY"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			ctx := context.Background()

			// Land on a known good schema, then re-capture so the recorded
			// fingerprint describes the state this case starts from.
			if _, err := db.Rollback(ctx, 0); err != nil {
				t.Fatalf("rollback: %v", err)
			}
			if _, err := db.Migrate(ctx); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			if err := db.CaptureFingerprint(ctx); err != nil {
				t.Fatalf("capture fingerprint: %v", err)
			}

			restore := func() {
				t.Helper()
				for _, stmt := range tc.restore {
					if _, err := db.SQL().ExecContext(context.Background(), stmt); err != nil {
						t.Fatalf("restore %q: %v", stmt, err)
					}
				}
				if err := db.CaptureFingerprint(context.Background()); err != nil {
					t.Fatalf("recapture fingerprint: %v", err)
				}
			}

			if _, err := db.SQL().ExecContext(ctx, tc.tamper); err != nil {
				t.Fatalf("tamper: %v", err)
			}
			t.Cleanup(restore)

			status, err := db.Status(ctx)
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			drifted := false
			for _, st := range status {
				if st.SchemaDrift {
					drifted = true
				}
				if st.Drift {
					t.Errorf("file drift reported for %s; this case changes the database, not the migration", st.Name)
				}
			}
			if !drifted {
				t.Error("Status reported no schema drift after the live schema changed")
			}

			// Restoring the schema must clear the report again, otherwise the
			// check would be a one-way alarm nobody trusts.
			restore()

			status, err = db.Status(ctx)
			if err != nil {
				t.Fatalf("Status after restore: %v", err)
			}
			for _, st := range status {
				if st.SchemaDrift {
					t.Error("schema drift still reported after the schema was restored")
				}
			}
		})
	}
}

// TestSchemaFingerprintIsStable pins that the fingerprint depends only on the
// schema shape, not on query order, so it does not flap between runs.
func TestSchemaFingerprintIsStable(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	db := newTestDB(t)
	ctx := context.Background()

	first, err := schemaFingerprint(ctx, db)
	if err != nil {
		t.Fatalf("schemaFingerprint: %v", err)
	}
	for range 5 {
		again, err := schemaFingerprint(ctx, db)
		if err != nil {
			t.Fatalf("schemaFingerprint: %v", err)
		}
		if again != first {
			t.Fatalf("fingerprint is unstable: %s then %s", first, again)
		}
	}
	if first == "" {
		t.Error("fingerprint is empty; an empty fingerprint compares equal to anything")
	}
}

// TestRowLevelSecurityIsolatesTenants is the multi-tenancy gate from the plan.
//
// Two tenants insert assets, then each reads back only its own. This is the
// property that makes Postgres, rather than a Go-side WHERE clause, the
// security boundary.
func TestRowLevelSecurityIsolatesTenants(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	db := newTestDB(t)
	ctx := context.Background()

	// A superuser or BYPASSRLS role ignores row-level security, so under such a role
	// every tenant would see every row and this test would prove nothing. Assert the
	// role is subject to RLS and fail with a clear reason, rather than a cryptic count
	// mismatch, if the suite is run against a privileged DSN.
	var bypass bool
	if err := db.SQL().QueryRowContext(ctx,
		"SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil {
		t.Fatalf("check role privileges: %v", err)
	}
	if bypass {
		t.Fatal("the test database role bypasses row-level security (superuser or BYPASSRLS); " +
			"run the suite as a NOSUPERUSER NOBYPASSRLS role or this test proves nothing")
	}

	if _, err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	suffix := time.Now().UnixNano()

	ids := map[string]int64{}
	for _, name := range []string{"alpha", "beta"} {
		var id int64
		err := db.SQL().QueryRowContext(ctx,
			"INSERT INTO org (slug, name) VALUES ($1, $2) RETURNING id",
			name+"-"+itoa(suffix), name).Scan(&id)
		if err != nil {
			t.Fatalf("insert org %s: %v", name, err)
		}
		ids[name] = id
	}
	t.Cleanup(func() {
		_, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE id = ANY($1)", []int64{ids["alpha"], ids["beta"]})
	})

	for name, id := range ids {
		scoped, err := db.WithOrg(ctx, id)
		if err != nil {
			t.Fatalf("WithOrg %s: %v", name, err)
		}
		err = scoped.InTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				"INSERT INTO entity (org_id, type, key) VALUES ($1, 'host', $2)",
				id, name+".example.test")
			return err
		})
		if err != nil {
			t.Fatalf("insert entity for %s: %v", name, err)
		}
	}

	for name, id := range ids {
		scoped, err := db.WithOrg(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		err = scoped.InTx(ctx, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "SELECT count(*) FROM entity").Scan(&n)
		})
		if err != nil {
			t.Fatalf("count entities for %s: %v", name, err)
		}
		if n != 1 {
			t.Errorf("tenant %s sees %d entities, want 1 (row-level security not applied)", name, n)
		}
	}
}

func TestOpenRejectsEmptyDSN(t *testing.T) {
	_, err := Open(context.Background(), Options{DSN: "  "})
	if err == nil {
		t.Fatal("expected an error for an empty DSN")
	}
	if !strings.Contains(err.Error(), "empty DSN") {
		t.Errorf("error should mention the empty DSN, got: %v", err)
	}
}

// TestDSNFromEnv covers the lookup order.
func TestDSNFromEnv(t *testing.T) {
	for _, k := range []string{"FALX_DSN", "DATABASE_URL", "PGDSN"} {
		t.Setenv(k, "")
	}
	if got := DSNFromEnv(); got != "" {
		t.Errorf("expected empty, got %q", got)
	}

	t.Setenv("DATABASE_URL", "postgres://b/")
	if got := DSNFromEnv(); got != "postgres://b/" {
		t.Errorf("DATABASE_URL not honoured: %q", got)
	}

	t.Setenv("FALX_DSN", "postgres://a/")
	if got := DSNFromEnv(); got != "postgres://a/" {
		t.Errorf("FALX_DSN should win: %q", got)
	}

	t.Setenv("FALX_DSN", "   ")
	if got := DSNFromEnv(); got != "postgres://b/" {
		t.Errorf("blank FALX_DSN should fall through, got %q", got)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf []byte
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	if neg {
		return "-" + string(buf)
	}
	return string(buf)
}

var _ = os.Getenv

// TestWithOrgDoesNotLeakAcrossPooledConnections pins that a tenant setting does
// not stick to whichever pooled connection happened to run it.
//
// A session-level set_config on the shared pool would live on one physical
// connection. A second connection
// then ran with no org (a tenant seeing nothing), and a connection last used for
// tenant B could serve tenant A (a tenant seeing another's rows). Holding one
// connection open forces the pool to use a second, which is what exposes it.
func TestWithOrgDoesNotLeakAcrossPooledConnections(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	suffix := time.Now().UnixNano()
	ids := map[string]int64{}
	for _, name := range []string{"gamma", "delta"} {
		var id int64
		if err := db.SQL().QueryRowContext(ctx,
			"INSERT INTO org (slug, name) VALUES ($1, $2) RETURNING id",
			name+"-"+itoa(suffix), name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	t.Cleanup(func() {
		_, _ = db.SQL().ExecContext(ctx, "DELETE FROM org WHERE id = ANY($1)", []int64{ids["gamma"], ids["delta"]})
	})

	a, err := db.WithOrg(ctx, ids["gamma"])
	if err != nil {
		t.Fatal(err)
	}
	b, err := db.WithOrg(ctx, ids["delta"])
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]*DB{"gamma": a, "delta": b} {
		if err := d.InTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				"INSERT INTO entity (org_id, type, key) VALUES ($1, 'host', $2)",
				ids[name], name+".example.test")
			return err
		}); err != nil {
			t.Fatalf("insert for %s: %v", name, err)
		}
	}

	// Occupy one connection so the pool has to open another.
	held, err := db.SQL().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	for round := range 20 {
		for name, d := range map[string]*DB{"gamma": a, "delta": b} {
			var host string
			if err := d.InTx(ctx, func(tx *sql.Tx) error {
				return tx.QueryRowContext(ctx, "SELECT key FROM entity").Scan(&host)
			}); err != nil {
				t.Fatalf("round %d, %s: %v", round, name, err)
			}
			if host != name+".example.test" {
				t.Fatalf("round %d: tenant %s read %q, want its own row", round, name, host)
			}
		}
	}
}

// TestRemovedRunStageAndScope previously held TestRunStageIsTenantIsolated and
// TestMigration0005MergesExistingDuplicateSnapshots. Both exercised the run_stage and
// scope_snapshot tables, which migration 0012 retired along with the old pipeline and
// scope gating, so the tests were removed with them.

func TestIsUndefinedTable(t *testing.T) {
	if !isUndefinedTable(fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: "42P01"})) {
		t.Error("a missing-table error was not recognised")
	}
	if isUndefinedTable(&pgconn.PgError{Code: "42501"}) || isUndefinedTable(errors.New("other")) {
		t.Error("an unrelated error was taken for a missing table")
	}
}
