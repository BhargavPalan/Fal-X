//go:build linux || darwin || freebsd

package main

import (
	"fmt"
	"plugin"

	"github.com/BhargavPalan/Fal-X/pkg/falx"
)

// loadPlugins opens Go plugin files and registers the sources they export.
func loadPlugins(paths []string) error {
	for _, path := range paths {
		if path == "" {
			continue
		}
		p, err := plugin.Open(path)
		if err != nil {
			return fmt.Errorf("open plugin %s: %w", path, err)
		}
		sym, err := p.Lookup("FalxSources")
		if err != nil {
			return fmt.Errorf("plugin %s: missing FalxSources symbol: %w", path, err)
		}
		fn, ok := sym.(func() []falx.Source)
		if !ok {
			return fmt.Errorf("plugin %s: FalxSources has signature %T, want func() []falx.Source", path, sym)
		}
		for _, source := range fn() {
			falx.Register(source)
		}
	}
	return nil
}
