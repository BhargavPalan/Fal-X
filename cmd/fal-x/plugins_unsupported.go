//go:build !linux && !darwin && !freebsd

package main

import "fmt"

// Go plugins are only supported on Unix-like platforms. Keep the CLI portable.
func loadPlugins(paths []string) error {
	for _, path := range paths {
		if path != "" {
			return fmt.Errorf("Go plugins are not supported on this platform (cannot load %s)", path)
		}
	}
	return nil
}
