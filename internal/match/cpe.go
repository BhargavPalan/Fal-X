package match

import (
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/intel"
)

// ParseCPE reads a CPE 2.2 or 2.3 name into the product and version it names. It
// accepts the CPE 2.2 form Shodan and InternetDB publish ("cpe:/a:nginx:nginx:1.18.0")
// and the CPE 2.3 form NVD uses ("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*").
// ok is false for a malformed name or a wildcard product.
func ParseCPE(value string) (prod Product, version string, ok bool) {
	v := strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(v, "cpe:2.3:"):
		_, vendor, product, ver, err := intel.ParseCPE(v)
		if err != nil {
			return Product{}, "", false
		}
		return cpeProduct(vendor, product, ver)
	case strings.HasPrefix(v, "cpe:/"):
		fields := splitCPE22(strings.TrimPrefix(v, "cpe:/"))
		if len(fields) < 3 {
			return Product{}, "", false
		}
		ver := ""
		if len(fields) > 3 {
			ver = fields[3]
		}
		return cpeProduct(fields[1], fields[2], ver)
	default:
		return Product{}, "", false
	}
}

// cpeProduct normalises the three identity fields and rejects wildcards.
func cpeProduct(vendor, product, version string) (Product, string, bool) {
	vendor = strings.ToLower(strings.TrimSpace(vendor))
	product = strings.ToLower(strings.TrimSpace(product))
	if vendor == "" || product == "" || vendor == "*" || vendor == "-" || product == "*" || product == "-" {
		return Product{}, "", false
	}
	version = strings.TrimSpace(version)
	if version == "*" || version == "-" {
		version = ""
	}
	return Product{Vendor: vendor, Product: product}, version, true
}

// splitCPE22 splits a CPE 2.2 URI body on unescaped colons and removes escapes.
func splitCPE22(s string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case s[i] == ':':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	return append(out, cur.String())
}
