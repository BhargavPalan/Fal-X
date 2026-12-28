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
	// Source is the plugin-facing collection contract.
	Source = sources.Source
	// Sink receives entities and facts emitted by a source.
	Sink = sources.Sink
	// Capability describes a source's inputs, outputs and cost.
	Capability = sources.Capability
	// Env carries scan-scoped keys and runtime options to a source.
	Env = sources.Env
	// Entity is a graph node produced or consumed by a source.
	Entity = graph.Entity
	// EntityType identifies the kind of graph node.
	EntityType = graph.EntityType
	// Ref identifies an entity by type and key.
	Ref = graph.Ref
	// Seed is an input target supplied to a source.
	Seed = graph.Seed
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
