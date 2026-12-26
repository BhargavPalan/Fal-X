package sources

import "testing"

func TestIsStaticAssetURL(t *testing.T) {
	static := []string{
		"https://example.test/app.js",
		"https://example.test/assets/site.css?v=2",
		"https://example.test/logo.png",
		"https://example.test/fonts/inter.woff2",
		"https://example.test/README.md",
		"https://example.test/LICENSE",
		"https://example.test/CHANGELOG.txt",
	}
	for _, u := range static {
		if !IsStaticAssetURL(u) {
			t.Errorf("IsStaticAssetURL(%q) = false, want true", u)
		}
	}
	for _, u := range []string{
		"https://example.test/",
		"https://example.test/api/users",
		"https://example.test/search?q=1",
		"https://example.test/products.json",
		"https://example.test/phpinfo.php",
	} {
		if IsStaticAssetURL(u) {
			t.Errorf("IsStaticAssetURL(%q) = true, want false", u)
		}
	}
}
