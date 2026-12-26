package pdtools

import (
	"strings"
	"testing"
)

func TestChildEnvAddsCredentialsWithoutOverridingProcess(t *testing.T) {
	got := childEnv([]string{"PATH=/bin", "GITHUB_TOKEN=process"}, map[string]string{
		"GITHUB_TOKEN": "file",
		"NVD_API_KEY":  "nvd",
	})
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "GITHUB_TOKEN=process") {
		t.Errorf("process value was overwritten:\n%s", joined)
	}
	if strings.Contains(joined, "GITHUB_TOKEN=file") {
		t.Errorf("file value shadowed the process value:\n%s", joined)
	}
	if !strings.Contains(joined, "NVD_API_KEY=nvd") {
		t.Errorf("file credential missing:\n%s", joined)
	}
}
