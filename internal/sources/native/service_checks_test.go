package native

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

func TestServiceChecksRedisAndFTP(t *testing.T) {
	redisLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer redisLn.Close()
	go func() {
		for {
			c, err := redisLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.TrimSpace(line) {
					case "PING":
						_, _ = c.Write([]byte("+PONG\r\n"))
					case "INFO server":
						_, _ = c.Write([]byte("$40\r\n# Server\r\nredis_version:7.2.0\r\n\r\n"))
					default:
						_, _ = c.Write([]byte("-ERR unknown\r\n"))
					}
				}
			}(c)
		}
	}()
	s := &ServiceChecks{Checks: []string{"redis"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: redisLn.Addr().String()}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high exposed-redis-no-auth") {
		t.Errorf("expected Redis finding, facts=%+v", sink.facts)
	}

	ftpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ftpLn.Close()
	go func() {
		for {
			c, err := ftpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("220 test FTP\r\n"))
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "USER"):
						_, _ = c.Write([]byte("331 password please\r\n"))
					case strings.HasPrefix(line, "PASS"):
						_, _ = c.Write([]byte("230 logged in\r\n"))
					}
				}
			}(c)
		}
	}()
	sink = &recSink{}
	s = &ServiceChecks{Checks: []string{"ftp"}}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: ftpLn.Addr().String()}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high anonymous-ftp") {
		t.Errorf("expected FTP finding, facts=%+v", sink.facts)
	}
}

func TestServiceChecksDockerAndKubernetesHTTP(t *testing.T) {
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"Version":"24.0.7","ApiVersion":"1.43","MinAPIVersion":"1.12"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer docker.Close()
	key := strings.TrimPrefix(docker.URL, "http://")
	s := &ServiceChecks{Checks: []string{"docker"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: key}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "critical exposed-docker-api") {
		t.Errorf("expected Docker API finding, facts=%+v", sink.facts)
	}

	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces" {
			_, _ = w.Write([]byte(`{"kind":"NamespaceList","items":[{"metadata":{"name":"default"}}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer kube.Close()
	kubeKey := strings.TrimPrefix(kube.URL, "https://")
	s = &ServiceChecks{Checks: []string{"kubernetes-tls"}}
	sink = &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: kubeKey}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high exposed-kubernetes-api") {
		t.Errorf("expected Kubernetes API finding, facts=%+v", sink.facts)
	}
}
