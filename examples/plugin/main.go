// Command plugin is an example Fal-X source plugin.
package main

import (
	"context"

	"github.com/BhargavPalan/Fal-X/pkg/falx"
)

// exampleSource is a minimal plugin source: it emits one finding for every URL.
type exampleSource struct{}

func (exampleSource) Capability() falx.Capability {
	return falx.Capability{
		Name:     "example/hello",
		Consumes: []falx.EntityType{falx.TypeURL},
		Produces: []falx.EntityType{falx.TypeFinding},
		Passive:  true,
		Cost:     1,
	}
}

func (exampleSource) Available(falx.Env) bool { return true }

func (exampleSource) Collect(_ context.Context, in falx.Entity, sink falx.Sink) error {
	self := sink.Entity(in.Type, in.Key, in.Key)
	sink.Fact(self, "finding", "info plugin-hello", 0.5)
	return nil
}

// FalxSources is the symbol the Fal-X plugin loader looks up.
func FalxSources() []falx.Source { return []falx.Source{exampleSource{}} }

func main() {}
