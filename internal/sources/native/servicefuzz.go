package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// ServiceFuzz sends a small set of non-destructive malformed payloads to
// non-HTTP services and compares them with a benign control connection. It is
// looking for repeatable crash, hang and debug-disclosure behaviour in network
// daemons, including services with no known vulnerability signature.
type ServiceFuzz struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewServiceFuzz returns the protocol mutation prober.
func NewServiceFuzz() *ServiceFuzz { return &ServiceFuzz{} }

// Capability marks it active, heavy and consuming a service.
func (s *ServiceFuzz) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/servicefuzz",
		Consumes: []graph.EntityType{graph.TypeService},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     3,
	}
}

// Available is always true; it uses the standard library.
func (s *ServiceFuzz) Available(sources.Env) bool { return true }

var serviceFuzzPayloads = []struct {
	name    string
	payload []byte
}{
	{"long-line", append(bytes.Repeat([]byte("A"), 8192), []byte("\r\n")...)},
	{"format-string", []byte("%s%s%s%s%s%n%n%n\r\n")},
	{"nul-bytes", append([]byte{0, 0, 0, 0, 0, 0, 0, 0}, []byte("\r\n")...)},
	{"oversized-length", append([]byte{0xff, 0xff, 0xff, 0xff}, bytes.Repeat([]byte("B"), 2048)...)},
	{"binary-mutation", bytes.Repeat([]byte{0x00, 0xff, 0x41, 0x7f}, 256)},
}

var serviceFuzzSkipPorts = map[int]bool{
	80: true, 443: true, 3000: true, 5000: true, 8000: true, 8080: true,
	8081: true, 8443: true, 8888: true, 9000: true, 9090: true, 5601: true,
}

var tlsServicePorts = map[int]bool{
	465: true, 636: true, 853: true, 989: true, 990: true, 993: true,
	995: true, 5986: true, 8883: true, 9093: true,
}

type serviceProbeResult struct {
	response []byte
	closed   bool
	elapsed  time.Duration
	ok       bool
}

// Collect compares malformed protocol probes with a benign control.
func (s *ServiceFuzz) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host, portStr, err := net.SplitHostPort(in.Key)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || serviceFuzzSkipPorts[port] {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := host + ":" + portStr
	if s.seen[key] {
		s.mu.Unlock()
		return nil
	}
	s.seen[key] = true
	s.mu.Unlock()

	control := serviceProbe(ctx, host, port, []byte("\r\n"), 800*time.Millisecond)
	if !control.ok || control.closed || looksHTTP(control.response) {
		return nil
	}
	self := sink.Entity(graph.TypeService, in.Key, in.Key)
	for _, p := range serviceFuzzPayloads {
		if ctx.Err() != nil {
			return nil
		}
		first := serviceProbe(ctx, host, port, p.payload, 1200*time.Millisecond)
		if !first.ok {
			continue
		}
		if debugSignature(string(first.response)) && !debugSignature(string(control.response)) {
			second := serviceProbe(ctx, host, port, p.payload, 1200*time.Millisecond)
			if second.ok && debugSignature(string(second.response)) {
				recordWebFinding(sink, self, "medium protocol-debug-disclosure "+p.name, "protocol_debug",
					"malformed "+p.name+" probe caused a debug/stack trace from "+in.Key,
					"# Replay the malformed payload against "+in.Key+" and inspect the response", 0.78)
				continue
			}
		}
		if first.closed && !control.closed {
			second := serviceProbe(ctx, host, port, p.payload, 1200*time.Millisecond)
			if second.ok && second.closed {
				recordWebFinding(sink, self, "medium protocol-crash-suspected "+p.name, "protocol_crash",
					"malformed "+p.name+" probe repeatedly closed the connection while the benign control stayed open",
					"# Replay a malformed "+p.name+" payload against "+in.Key+" and monitor process/service health", 0.72)
				continue
			}
		}
		if first.elapsed >= 1100*time.Millisecond && control.elapsed < 700*time.Millisecond {
			second := serviceProbe(ctx, host, port, p.payload, 1200*time.Millisecond)
			if second.ok && second.elapsed >= 1100*time.Millisecond {
				recordWebFinding(sink, self, "medium protocol-hang-suspected "+p.name, "protocol_hang",
					"malformed "+p.name+" probe repeatedly delayed the response by "+first.elapsed.Round(time.Millisecond).String(),
					"# Replay a malformed "+p.name+" payload against "+in.Key+" and monitor latency", 0.7)
			}
		}
	}
	return nil
}

func serviceProbe(ctx context.Context, host string, port int, payload []byte, wait time.Duration) serviceProbeResult {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return serviceProbeResult{}
	}
	defer conn.Close()
	if tlsServicePorts[port] {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // protocol fuzzing target may use a self-signed cert
		if err := tc.HandshakeContext(ctx); err != nil {
			return serviceProbeResult{}
		}
		conn = tc
	}
	start := time.Now()
	_ = conn.SetDeadline(time.Now().Add(wait))
	reader := bufio.NewReader(conn)
	// Read any banner the service volunteers before we write.
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	banner, _ := reader.ReadString('\n')
	_ = conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write(payload); err != nil {
		return serviceProbeResult{response: []byte(banner), closed: true, elapsed: time.Since(start), ok: true}
	}
	var out bytes.Buffer
	out.WriteString(banner)
	tmp := make([]byte, 4096)
	for out.Len() < 64<<10 {
		n, err := reader.Read(tmp)
		if n > 0 {
			out.Write(tmp[:n])
		}
		if err != nil {
			if err == io.EOF {
				return serviceProbeResult{response: out.Bytes(), closed: true, elapsed: time.Since(start), ok: true}
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return serviceProbeResult{response: out.Bytes(), elapsed: time.Since(start), ok: true}
			}
			return serviceProbeResult{response: out.Bytes(), closed: true, elapsed: time.Since(start), ok: true}
		}
	}
	return serviceProbeResult{response: out.Bytes(), elapsed: time.Since(start), ok: true}
}

func looksHTTP(b []byte) bool {
	return bytes.Contains(b, []byte("HTTP/1.0 ")) || bytes.Contains(b, []byte("HTTP/1.1 "))
}
