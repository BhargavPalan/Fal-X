package native

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestWebSocketsDetectHandshakeAcceptance(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil || strings.TrimSpace(line) == "" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n"))
			}(c)
		}
	}()
	host := ln.Addr().String()
	w := NewWebSockets()
	s := &recSink{}
	if err := w.Collect(context.Background(), graph.Entity{Type: graph.TypeURL, Key: "http://" + host + "/"}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium websocket-unauthenticated") {
		t.Errorf("expected unauthenticated websocket finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "medium websocket-cross-origin") {
		t.Errorf("expected cross-origin websocket finding, facts=%+v", s.facts)
	}
}
