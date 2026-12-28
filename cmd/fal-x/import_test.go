package main

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/storetest"
)

func TestImportNucleiNmapAndBurp(t *testing.T) {
	db := storetest.NewTestDB(t)
	ctx := context.Background()
	slug := "import-" + strings.ReplaceAll(t.Name(), "/", "-")
	id, err := db.EnsureOrg(ctx, slug, slug)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := db.WithOrg(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	nuclei := `{"template-id":"CVE-2026-1234","matched-at":"https://app.test/login","info":{"name":"Test CVE","severity":"high","classification":{"cve-id":["CVE-2026-1234"]}}}` + "\n"
	nmapXML := `<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/><script id="ssl-heartbleed" output="VULNERABLE: CVE-2014-0160"/></port></ports></host></nmaprun>`
	burpXML := `<?xml version="1.0"?><issues><issue><name>SQL injection</name><host>https://app.test</host><path>/login</path><location>https://app.test/login</location><severity>High</severity><confidence>Certain</confidence><issueDetail>error based</issueDetail></issue></issues>`
	for _, tc := range []struct {
		format string
		body   string
	}{
		{"nuclei-json", nuclei},
		{"nmap-xml", nmapXML},
		{"burp-xml", burpXML},
	} {
		var count int
		if err := scoped.InTx(ctx, func(tx *sql.Tx) error {
			var err error
			switch tc.format {
			case "nuclei-json":
				count, err = importNuclei(ctx, tx, strings.NewReader(tc.body))
			case "nmap-xml":
				count, err = importNmap(ctx, tx, strings.NewReader(tc.body))
			case "burp-xml":
				count, err = importBurp(ctx, tx, strings.NewReader(tc.body))
			}
			return err
		}); err != nil {
			t.Fatalf("%s: %v", tc.format, err)
		}
		if count == 0 {
			t.Errorf("%s imported no findings", tc.format)
		}
	}
}
