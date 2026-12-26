package sources

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/util"
)

// credentialAliases maps the environment variable names an operator may write in
// config/.env (or export in the process environment) onto the key names the source
// adapters read from Env.Keys.
var credentialAliases = []struct{ env, key string }{
	{"SHODAN_API_KEY", "shodan"},
	{"CENSYS_TOKEN", "censys"},
	{"CENSYS_API_ID", "censys_id"},
	{"CENSYS_API_SECRET", "censys_secret"},
	{"GITHUB_TOKEN", "github"},
	{"SECURITYTRAILS_API_KEY", "securitytrails"},
	{"SECURITYTRAILS_KEY", "securitytrails"},
	{"VIRUSTOTAL_API_KEY", "virustotal"},
	{"CHAOS_API_KEY", "chaos"},
	{"FULLHUNT_API_KEY", "fullhunt"},
	{"LEAKIX_API_KEY", "leakix"},
	{"NETLAS_API_KEY", "netlas"},
	{"ZOOMEYE_API_KEY", "zoomeye"},
	{"HUNTER_API_KEY", "hunter"},
}

// directKeys are also accepted under their bare source name, so a file may say
// "shodan=..." as well as "SHODAN_API_KEY=...".
var directKeys = []string{
	"shodan", "censys", "github", "securitytrails", "virustotal", "chaos",
	"fullhunt", "leakix", "netlas", "zoomeye", "hunter",
}

// keysFromVars turns one set of variable names into source keys. An explicit
// CENSYS_API_ID plus CENSYS_API_SECRET is joined into the id:secret form the Censys
// adapter sends as HTTP Basic auth.
func keysFromVars(vars map[string]string) map[string]string {
	keys := map[string]string{}
	for _, a := range credentialAliases {
		v := strings.TrimSpace(vars[a.env])
		if v == "" {
			continue
		}
		switch a.key {
		case "censys_id", "censys_secret":
			keys[a.key] = v
		default:
			if keys[a.key] == "" {
				keys[a.key] = v
			}
		}
	}
	if keys["censys"] == "" && keys["censys_id"] != "" && keys["censys_secret"] != "" {
		keys["censys"] = keys["censys_id"] + ":" + keys["censys_secret"]
	}
	delete(keys, "censys_id")
	delete(keys, "censys_secret")
	for _, name := range directKeys {
		if keys[name] == "" {
			if v := strings.TrimSpace(vars[name]); v != "" {
				keys[name] = v
			}
		}
	}
	return keys
}

// LoadEnv builds the source environment from an optional credential file and the
// process environment. Process variables override file values of the same name. A
// missing credential file is not an error, since every key is optional; other read
// failures and parse warnings are returned without ever echoing a value.
//
// environ is the KEY=VALUE list in os.Environ format, passed in so the loader is
// testable without mutating the process environment.
func LoadEnv(path string, environ []string) (Env, []util.EnvWarning, error) {
	env := Env{Keys: map[string]string{}, Vars: map[string]string{}}
	var warns []util.EnvWarning

	fileVars := map[string]string{}
	if path != "" {
		vars, w, err := util.EnvFile(path)
		switch {
		case err == nil:
			warns = append(warns, w...)
			warns = append(warns, util.CheckEnvFilePerms(path)...)
			for k, v := range vars {
				fileVars[k] = v
				env.Vars[k] = v
			}
		case errors.Is(err, fs.ErrNotExist):
			// The credential file is optional.
		default:
			return env, warns, err
		}
	}

	procVars := map[string]string{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || v == "" {
			continue
		}
		procVars[k] = v
	}

	for k, v := range keysFromVars(fileVars) {
		env.Keys[k] = v
	}
	for k, v := range keysFromVars(procVars) {
		env.Keys[k] = v
	}
	return env, warns, nil
}
