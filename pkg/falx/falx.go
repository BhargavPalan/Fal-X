// Package falx is the public Go plugin SDK for Fal-X sources.
//
// Build a plugin with:
//
//	go build -buildmode=plugin -o mysource.so ./plugin
//
// The plugin must export a function:
//
//	func FalxSources() []falx.Source { return []falx.Source{&mySource{}} }
//
// Load it with `fal-x scan <target> --plugin ./mysource.so`.
package falx

import (
	"sync"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// Public aliases for plugin authors.
type (
	Source     = sources.Source
	Sink       = sources.Sink
	Capability = sources.Capability
	Env        = sources.Env
	Entity     = graph.Entity
	EntityType = graph.EntityType
	Ref        = graph.Ref
	Seed       = graph.Seed
)

// Entity type constants.
const (
	TypeHost     = graph.TypeHost
	TypeDomain   = graph.TypeDomain
	TypeURL      = graph.TypeURL
	TypeIP       = graph.TypeIP
	TypeService  = graph.TypeService
	TypeNetblock = graph.TypeNetblock
	TypeASN      = graph.TypeASN
	TypeFinding  = graph.TypeFinding
	TypeEndpoint = graph.TypeEndpoint
	TypeDocument = graph.TypeDocument
)

var (
	mu       sync.RWMutex
	registry []Source
)

// Register adds a source to the plugin registry. The scanner loads all
// registered sources into its engine for subsequent runs.
func Register(s Source) {
	if s == nil {
		return
	}
	mu.Lock()
	registry = append(registry, s)
	mu.Unlock()
}

// Sources returns the registered plugin sources.
func Sources() []Source {
	mu.RLock()
	defer mu.RUnlock()
	return append([]Source(nil), registry...)
}
