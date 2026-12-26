package sources

import (
	"net/url"
	"path"
	"strings"
)

// staticAssetExtensions are file types that carry no server-side attack surface
// worth active probing. They are skipped by the active web checker, the HTML
// crawler, katana output and nuclei targets.
var staticAssetExtensions = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".bmp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true, ".avi": true, ".mov": true,
	".zip": true, ".gz": true, ".tar": true, ".rar": true, ".7z": true,
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true,
}

var staticDocNames = map[string]bool{
	"readme": true, "license": true, "licence": true, "changelog": true,
	"changes": true, "authors": true, "contributing": true, "notice": true,
	"copying": true, "security": true, "code_of_conduct": true,
}

// IsStaticAssetURL reports whether raw points at a static asset, document or
// boilerplate repo file that active scanners should skip. It is intentionally
// conservative: only well-known static extensions and README/LICENSE-style
// files are matched, so an extensionless API path is never skipped.
func IsStaticAssetURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	if p == "" || p == "/" {
		return false
	}
	ext := strings.ToLower(path.Ext(p))
	if staticAssetExtensions[ext] {
		return true
	}
	base := strings.ToLower(path.Base(p))
	if staticDocNames[base] {
		return true
	}
	if ext == ".md" || ext == ".rst" || strings.HasPrefix(base, "readme.") ||
		strings.HasPrefix(base, "license.") || strings.HasPrefix(base, "licence.") ||
		strings.HasPrefix(base, "changelog.") {
		return true
	}
	return false
}
