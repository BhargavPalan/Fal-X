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
	redisLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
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

	ftpLn, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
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

func TestServiceChecksDockerRegistry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/_catalog" {
			_, _ = w.Write([]byte(`{"repositories":["app/api","app/web"]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	key := strings.TrimPrefix(srv.URL, "http://")
	s := &ServiceChecks{Checks: []string{"registry"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: key}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high exposed-docker-registry") {
		t.Errorf("expected Docker registry finding, facts=%+v", sink.facts)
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

func TestServiceChecksGRPC(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00})
	}()
	s := &ServiceChecks{Checks: []string{"grpc"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: ln.Addr().String()}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "medium exposed-grpc-service") {
		t.Errorf("expected gRPC finding, facts=%+v", sink.facts)
	}
}

func TestServiceChecksSNMPPublicCommunity(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		_, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := append([]byte{0x30, 0x1e, 0x02, 0x01, 0x00, 0x04, 0x06}, []byte("public")...)
		resp = append(resp, 0x04, 0x0b)
		resp = append(resp, []byte("falx-snmp-x")...)
		_, _ = pc.WriteTo(resp, addr)
	}()
	s := &ServiceChecks{Checks: []string{"snmp"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: pc.LocalAddr().String()}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high snmp-public-community") {
		t.Errorf("expected SNMP finding, facts=%+v", sink.facts)
	}
}

func TestServiceChecksSOAPWSDL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "wsdl" {
			_, _ = w.Write([]byte(`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"></wsdl:definitions>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	key := strings.TrimPrefix(srv.URL, "http://")
	s := &ServiceChecks{Checks: []string{"soap"}}
	sink := &recSink{}
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: key}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "low exposed-wsdl") {
		t.Errorf("expected WSDL finding, facts=%+v", sink.facts)
	}
}

func TestServiceChecksGrafanaAndMinIO(t *testing.T) {
	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/admin/settings" {
			_, _ = w.Write([]byte(`{"basic":{"appSubUrl":""},"database":{"type":"sqlite3"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer grafana.Close()
	s := &ServiceChecks{Checks: []string{"grafana"}}
	sink := &recSink{}
	key := strings.TrimPrefix(grafana.URL, "http://")
	if err := s.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: key}, sink); err != nil {
		t.Fatal(err)
	}
	if !sink.hasFact("finding", "high exposed-grafana-admin") {
		t.Errorf("expected Grafana finding, facts=%+v", sink.facts)
	}

	minio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0"?><ListBucketResult><Name>backups</Name><Contents><Key>db.sql</Key></Contents></ListBucketResult>`))
	}))
	defer minio.Close()
	s2 := &ServiceChecks{Checks: []string{"minio"}}
	sink2 := &recSink{}
	if err := s2.Collect(context.Background(), graph.Entity{Type: graph.TypeService, Key: strings.TrimPrefix(minio.URL, "http://")}, sink2); err != nil {
		t.Fatal(err)
	}
	if !sink2.hasFact("finding", "high exposed-minio") {
		t.Errorf("expected MinIO finding, facts=%+v", sink2.facts)
	}
}
