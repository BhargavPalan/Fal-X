package main

import (
	"context"
	"database/sql"

	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/match"
	"github.com/BhargavPalan/Fal-X/internal/store"
)

// runMatchPass joins the freshly collected software evidence to the synced
// vulnerability data after a scan or monitor cycle, so a scan produces its CVE
// matches without a separate command when NVD data is present. A missing match
// table or an absent NVD corpus is reported and never fails the scan that just
// succeeded.
func runMatchPass(ctx context.Context, db *store.DB, orgID int64) {
	var sum match.Summary
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		var err error
		sum, err = match.Run(ctx, tx, orgID)
		return err
	})
	if err != nil {
		logging.Warn("matching skipped: %v", err)
		return
	}
	if !sum.CPEData {
		logging.Info("vulnerability matching skipped: no NVD product/version data synced; run: fal-x intel sync --source nvd")
		return
	}
	logging.Ok("vulnerability matching: %d match(es) on %d asset(s) from %d software sighting(s)",
		sum.Total(), sum.Assets, sum.Observations)
}
