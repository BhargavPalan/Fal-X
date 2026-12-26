package main

import (
	"os"
	"path/filepath"

	"github.com/BhargavPalan/Fal-X/internal/config"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// loadSourceEnv loads the optional credential file from config/.env under the
// project home and layers the process environment over it. A missing file is
// normal; a parse warning or an over-permissive file mode is logged without the
// value.
func loadSourceEnv() (sources.Env, error) {
	path := filepath.Join(config.Home(), "config", ".env")
	env, warns, err := sources.LoadEnv(path, os.Environ())
	if err != nil {
		return env, logging.Runtimef("credentials: %v", err)
	}
	for _, w := range warns {
		logging.Warn("%s", w.Message)
	}
	return env, nil
}
