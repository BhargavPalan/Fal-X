package native

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// ServiceHTTP probes an open service address (host:port) for an HTTP or HTTPS
// application. Port scanners and internet-scan engines emit service entities for
// every open port; this source turns the web-serving ones into URLs so the
// crawler, web checks and matcher can inspect them, including applications on
// non-standard ports.
type ServiceHTTP struct {
	Client *http.Client
}

// NewServiceHTTP returns the prober with the shared target-facing client.
func NewServiceHTTP() *ServiceHTTP {
	return &ServiceHTTP{Client: newProbeClient(8 * time.Second)}
}

// Capability marks it active, consuming a service address and producing a URL.
func (s *ServiceHTTP) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/servicehttp",
		Consumes: []graph.EntityType{graph.TypeService},
		Produces: []graph.EntityType{graph.TypeURL},
		Passive:  false,
		Cost:     1,
	}
}

// Available is always true; it uses the standard library.
func (s *ServiceHTTP) Available(sources.Env) bool { return true }

// Collect tries HTTPS/HTTP on the service's port and records the first that
// answers as a URL served by the service, reusing the HTTP probe's fingerprinting
// and excavation so the service entity carries the server and technology facts.
func (s *ServiceHTTP) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host, port, err := net.SplitHostPort(in.Key)
	if err != nil || host == "" || port == "" {
		return nil //nolint:nilerr // non-service entities are not HTTP service targets
	}
	self := sink.Entity(graph.TypeService, in.Key, in.Key)
	authority := net.JoinHostPort(host, port)
	schemes := []string{"http", "https"}
	if port == "443" || port == "8443" || port == "9443" {
		schemes = []string{"https", "http"}
	}
	p := &HTTPProbe{Client: s.Client}
	for _, scheme := range schemes {
		if p.emit(ctx, scheme+"://"+authority, host, self, sink) {
			return nil
		}
	}
	return nil
}
