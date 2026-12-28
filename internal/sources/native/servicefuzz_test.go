package native

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestServiceFuzzDetectsCrashAndDebug(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if len(line) > 4096 {
						return
					}
					if strings.Contains(line, "%s") {
						_, _ = c.Write([]byte("panic: format string in parser\n"))
						time.Sleep(100 * time.Millisecond)
						return
					}
					_, _ = c.Write([]byte("OK\n"))
				}
			}(conn)
		}
	}()
	s := &recSink{}
	f := NewServiceFuzz()
	if err := f.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: ln.Addr().String()}, s); err != nil {
		t.Fatal(err)
	}
	if !s.hasFact("finding", "medium protocol-crash-suspected long-line") {
		t.Errorf("expected crash finding, facts=%+v", s.facts)
	}
	if !s.hasFact("finding", "medium protocol-debug-disclosure format-string") {
		t.Errorf("expected debug finding, facts=%+v", s.facts)
	}
}
