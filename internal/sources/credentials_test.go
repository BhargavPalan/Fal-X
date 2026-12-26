package sources

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvMapsCredentialFileAndProcessEnvironment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	content := "" +
		"# comment\n" +
		"SHODAN_API_KEY=file-shodan\n" +
		"CENSYS_TOKEN=id:secret\n" +
		"GITHUB_TOKEN=file-github\n" +
		"SECURITYTRAILS_API_KEY=st-key\n" +
		"VIRUSTOTAL_API_KEY=vt-key\n" +
		"CHAOS_API_KEY=chaos-key\n" +
		"FULLHUNT_API_KEY=fh-key\n" +
		"LEAKIX_API_KEY=lx-key\n" +
		"NETLAS_API_KEY=netlas-key\n" +
		"ZOOMEYE_API_KEY=ze-key\n" +
		"HUNTER_API_KEY=hunter-key\n" +
		"NVD_API_KEY=nvd-key\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env, _, err := LoadEnv(path, []string{"GITHUB_TOKEN=proc-github", "SHODAN_API_KEY="})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"shodan": "file-shodan", "censys": "id:secret", "github": "proc-github",
		"securitytrails": "st-key", "virustotal": "vt-key", "chaos": "chaos-key",
		"fullhunt": "fh-key", "leakix": "lx-key", "netlas": "netlas-key",
		"zoomeye": "ze-key", "hunter": "hunter-key",
	}
	for k, v := range want {
		if env.Keys[k] != v {
			t.Errorf("Keys[%q] = %q, want %q", k, env.Keys[k], v)
		}
	}
	// An empty process variable does not erase the file's value.
	if env.Vars["NVD_API_KEY"] != "nvd-key" {
		t.Errorf("Vars missing file values: %+v", env.Vars)
	}
}

func TestLoadEnvJoinsCensysIDAndSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("CENSYS_API_ID=abc\nCENSYS_API_SECRET=xyz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, _, err := LoadEnv(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if env.Keys["censys"] != "abc:xyz" {
		t.Errorf("censys = %q, want abc:xyz", env.Keys["censys"])
	}
	if _, ok := env.Keys["censys_id"]; ok {
		t.Errorf("helper key leaked into Keys: %+v", env.Keys)
	}
}

func TestLoadEnvAcceptsBareNamesAndIgnoresMissingFile(t *testing.T) {
	env, warns, err := LoadEnv(filepath.Join(t.TempDir(), "absent.env"), []string{"shodan=direct"})
	if err != nil {
		t.Fatalf("missing credential file should not fail: %v", err)
	}
	if len(warns) != 0 {
		t.Errorf("unexpected warnings for missing file: %v", warns)
	}
	if env.Keys["shodan"] != "direct" {
		t.Errorf("direct key = %q, want direct", env.Keys["shodan"])
	}
	if env.Keys["github"] != "" {
		t.Errorf("unset key = %q", env.Keys["github"])
	}
}

func TestLoadEnvReportsMalformedFileWithoutLeakingValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("NOT A VALID LINE secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, warns, err := LoadEnv(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) == 0 {
		t.Fatal("expected a warning for the malformed line")
	}
	for _, w := range warns {
		if contains(w.Message, "secret-value") {
			t.Errorf("warning leaked the value: %q", w.Message)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
