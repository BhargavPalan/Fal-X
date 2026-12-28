package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// ServiceChecks probes discovered TCP services for common unauthenticated
// daemon exposures (Redis, Docker, Kubernetes, Elasticsearch, etcd, Jenkins,
// FTP and similar). Each check is read-only and confirmed by a protocol-specific
// response signature so a generic open port never creates a finding.
type ServiceChecks struct {
	// Checks overrides port-based selection (used by tests and explicit probes).
	Checks []string
}

// NewServiceChecks returns the daemon exposure checker.
func NewServiceChecks() *ServiceChecks { return &ServiceChecks{} }

// Capability marks it active, heavy and consuming a service.
func (s *ServiceChecks) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/servicechecks",
		Consumes: []graph.EntityType{graph.TypeService},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (s *ServiceChecks) Available(sources.Env) bool { return true }

var serviceChecksByPort = map[int][]string{
	21:    {"ftp"},
	80:    {"soap"},
	161:   {"snmp"},
	443:   {"soap-tls"},
	2375:  {"docker"},
	2376:  {"docker-tls"},
	2379:  {"etcd"},
	3000:  {"grafana"},
	5000:  {"registry"},
	4646:  {"nomad"},
	5984:  {"couchdb"},
	6379:  {"redis"},
	8000:  {"soap"},
	8080:  {"jenkins", "soap"},
	8081:  {"soap"},
	8200:  {"vault"},
	8443:  {"kubernetes-tls", "soap-tls"},
	8500:  {"consul"},
	8888:  {"soap"},
	9000:  {"minio"},
	9090:  {"prometheus"},
	9200:  {"elasticsearch"},
	11211: {"memcached"},
	15672: {"rabbitmq"},
	16443: {"kubernetes-tls"},
	10250: {"kubelet-tls"},
	50051: {"grpc"},
	6443:  {"kubernetes-tls"},
}

// Collect probes the service with the checks selected for its port (or Checks).
func (s *ServiceChecks) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	host, portStr, err := net.SplitHostPort(in.Key)
	if err != nil {
		return nil //nolint:nilerr // non-service entities are not service-check targets
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return nil //nolint:nilerr // malformed service keys are skipped
	}
	names := s.Checks
	if len(names) == 0 {
		names = serviceChecksByPort[port]
	}
	if len(names) == 0 {
		return nil
	}
	self := sink.Entity(graph.TypeService, in.Key, in.Key)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil //nolint:nilerr // cancellation stops service checks without failing the scan
		}
		var (
			finding  string
			exposure string
			evidence string
			repro    string
			ok       bool
		)
		switch name {
		case "redis":
			ok, evidence, repro = probeRedis(ctx, host, port)
			finding, exposure = "high exposed-redis-no-auth", "exposed_redis"
		case "memcached":
			ok, evidence, repro = probeMemcached(ctx, host, port)
			finding, exposure = "medium exposed-memcached", "exposed_memcached"
		case "docker", "docker-tls":
			ok, evidence, repro = probeDocker(ctx, host, port, name == "docker-tls")
			finding, exposure = "critical exposed-docker-api", "exposed_docker_api"
		case "elasticsearch":
			ok, evidence, repro = probeElasticsearch(ctx, host, port)
			finding, exposure = "high exposed-elasticsearch", "exposed_elasticsearch"
		case "kubernetes-tls":
			ok, evidence, repro = probeKubernetes(ctx, host, port)
			finding, exposure = "high exposed-kubernetes-api", "exposed_kubernetes_api"
		case "kubelet-tls":
			ok, evidence, repro = probeKubelet(ctx, host, port)
			finding, exposure = "high exposed-kubelet", "exposed_kubelet"
		case "etcd":
			ok, evidence, repro = probeEtcd(ctx, host, port)
			finding, exposure = "high exposed-etcd", "exposed_etcd"
		case "consul":
			ok, evidence, repro = probeConsul(ctx, host, port)
			finding, exposure = "high exposed-consul", "exposed_consul"
		case "nomad":
			ok, evidence, repro = probeNomad(ctx, host, port)
			finding, exposure = "medium exposed-nomad", "exposed_nomad"
		case "vault":
			ok, evidence, repro = probeVault(ctx, host, port)
			finding, exposure = "critical exposed-vault", "exposed_vault"
		case "rabbitmq":
			ok, evidence, repro = probeRabbitMQ(ctx, host, port)
			finding, exposure = "high exposed-rabbitmq-management", "exposed_rabbitmq"
		case "jenkins":
			ok, evidence, repro = probeJenkins(ctx, host, port)
			finding, exposure = "high exposed-jenkins-script-console", "exposed_jenkins"
		case "prometheus":
			ok, evidence, repro = probePrometheus(ctx, host, port)
			finding, exposure = "medium exposed-prometheus", "exposed_prometheus"
		case "couchdb":
			ok, evidence, repro = probeCouchDB(ctx, host, port)
			finding, exposure = "high exposed-couchdb", "exposed_couchdb"
		case "registry":
			ok, evidence, repro = probeDockerRegistry(ctx, host, port)
			finding, exposure = "high exposed-docker-registry", "exposed_docker_registry"
		case "grafana":
			ok, evidence, repro = probeGrafana(ctx, host, port)
			finding, exposure = "high exposed-grafana-admin", "exposed_grafana"
		case "minio":
			ok, evidence, repro = probeMinIO(ctx, host, port)
			finding, exposure = "high exposed-minio", "exposed_minio"
		case "ftp":
			ok, evidence, repro = probeAnonymousFTP(ctx, host, port)
			finding, exposure = "high anonymous-ftp", "anonymous_ftp"
		case "grpc":
			ok, evidence, repro = probeGRPC(ctx, host, port)
			finding, exposure = "medium exposed-grpc-service", "exposed_grpc"
		case "snmp":
			ok, evidence, repro = probeSNMP(ctx, host, port)
			finding, exposure = "high snmp-public-community", "snmp_public"
		case "soap", "soap-tls":
			ok, evidence, repro = probeSOAP(ctx, host, port, name == "soap-tls")
			finding, exposure = "low exposed-wsdl", "exposed_wsdl"
		default:
			continue
		}
		if ok {
			recordWebFinding(sink, self, finding, exposure, evidence, repro, 0.9)
		}
	}
	return nil
}

func serviceHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // daemon probes must work with self-signed certs
		},
	}
}

func svcGet(ctx context.Context, rawURL string, headers map[string]string) ([]byte, int, http.Header, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, nil, false
	}
	req.Header.Set("User-Agent", "fal-x")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := serviceHTTPClient().Do(req)
	if err != nil {
		return nil, 0, nil, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return body, resp.StatusCode, resp.Header, true
}

func probeRedis(ctx context.Context, host string, port int) (bool, string, string) {
	conn, ok := dialService(ctx, host, port)
	if !ok {
		return false, "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false, "", ""
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(strings.TrimSpace(line), "+PONG") {
		return false, "", ""
	}
	_, _ = conn.Write([]byte("INFO server\r\n"))
	info := make([]byte, 4096)
	n, _ := r.Read(info)
	text := string(info[:n])
	if !strings.Contains(text, "redis_version:") && !strings.Contains(text, "# Server") {
		return false, "", ""
	}
	ver := ""
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "redis_version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(l, "redis_version:"))
			break
		}
	}
	ev := "PING returned +PONG and INFO server succeeded"
	if ver != "" {
		ev += " (redis_version " + ver + ")"
	}
	return true, ev, "redis-cli -h " + host + " -p " + strconv.Itoa(port) + " PING"
}

func probeMemcached(ctx context.Context, host string, port int) (bool, string, string) {
	conn, ok := dialService(ctx, host, port)
	if !ok {
		return false, "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("stats\r\n"))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	text := string(buf[:n])
	if strings.Contains(text, "STAT ") && (strings.Contains(text, "STAT pid") || strings.Contains(text, "STAT uptime")) {
		return true, "memcached stats returned unauthenticated (STAT pid/uptime present)",
			"printf 'stats\\r\\n' | nc " + host + " " + strconv.Itoa(port)
	}
	return false, "", ""
}

func probeDocker(ctx context.Context, host string, port int, tlsMode bool) (bool, string, string) {
	scheme := "http"
	if tlsMode {
		scheme = "https"
	}
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/version", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	lower := strings.ToLower(string(body))
	if !strings.Contains(lower, `"apiversion"`) || (!strings.Contains(lower, `"version"`) && !strings.Contains(lower, "docker")) {
		return false, "", ""
	}
	return true, "GET /version returned Docker API JSON (ApiVersion present)", "curl -sSk " + base + "/version"
}

func probeElasticsearch(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/", nil)
	if ok && status == http.StatusOK {
		lower := string(body)
		if strings.Contains(lower, `"cluster_name"`) && strings.Contains(lower, `"lucene_version"`) {
			return true, "GET / returned Elasticsearch cluster JSON", "curl -sSk " + base + "/"
		}
	}
	body, status, _, ok = svcGet(ctx, base+"/_cat/indices", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), "open") {
		return true, "GET /_cat/indices returned index listing without authentication", "curl -sSk " + base + "/_cat/indices"
	}
	return false, "", ""
}

func probeKubernetes(ctx context.Context, host string, port int) (bool, string, string) {
	base := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/api/v1/namespaces", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"kind":"NamespaceList"`) {
		return true, "anonymous GET /api/v1/namespaces returned NamespaceList", "curl -sSk " + base + "/api/v1/namespaces"
	}
	return false, "", ""
}

func probeKubelet(ctx context.Context, host string, port int) (bool, string, string) {
	base := "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/pods", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	lower := string(body)
	if strings.Contains(lower, `"kind":"PodList"`) || (strings.Contains(lower, `"items"`) && strings.Contains(lower, `"metadata"`)) {
		return true, "anonymous GET /pods returned kubelet PodList", "curl -sSk " + base + "/pods"
	}
	return false, "", ""
}

func probeEtcd(ctx context.Context, host string, port int) (bool, string, string) {
	var lastBody []byte
	var lastStatus int
	var lastBase string
	for _, scheme := range []string{"http", "https"} {
		base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
		body, status, _, ok := svcGet(ctx, base+"/version", nil)
		if ok {
			lastBody, lastStatus, lastBase = body, status, base
			if status == http.StatusOK && strings.Contains(string(body), "etcd") {
				return true, "GET /version returned etcd version JSON", "curl -sSk " + base + "/version"
			}
		}
		// v2 keys API may be exposed even if /version is not.
		body, status, _, ok = svcGet(ctx, base+"/v2/keys/", nil)
		if ok && status == http.StatusOK && strings.Contains(string(body), `"action":"get"`) {
			return true, "GET /v2/keys/ returned etcd key listing", "curl -sSk " + base + "/v2/keys/"
		}
	}
	if lastStatus == http.StatusOK && len(lastBody) > 0 {
		_ = lastBase
	}
	return false, "", ""
}

func probeConsul(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/v1/agent/self", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"Config"`) && strings.Contains(string(body), `"Member"`) {
		return true, "GET /v1/agent/self returned Consul agent configuration", "curl -sSk " + base + "/v1/agent/self"
	}
	return false, "", ""
}

func probeNomad(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/v1/agent/self", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"config"`) && strings.Contains(string(body), `"member"`) {
		return true, "GET /v1/agent/self returned Nomad agent state", "curl -sSk " + base + "/v1/agent/self"
	}
	return false, "", ""
}

func probeVault(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/v1/sys/mounts", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	if strings.Contains(string(body), `"data"`) && strings.Contains(string(body), `"type"`) && strings.Contains(string(body), `"secret"`) {
		return true, "GET /v1/sys/mounts returned Vault secrets engine listing without authentication", "curl -sSk " + base + "/v1/sys/mounts"
	}
	return false, "", ""
}

func probeRabbitMQ(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/api/overview", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), "rabbitmq_version") {
		return true, "GET /api/overview returned RabbitMQ management overview without authentication", "curl -sSk " + base + "/api/overview"
	}
	return false, "", ""
}

func probeJenkins(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/script", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	text := string(body)
	if strings.Contains(text, "Script Console") && !strings.Contains(strings.ToLower(text), `type="password"`) {
		return true, "GET /script returned the Jenkins Script Console page without authentication", "curl -sSk " + base + "/script"
	}
	return false, "", ""
}

func probePrometheus(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/api/v1/status/buildinfo", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"goVersion"`) && strings.Contains(string(body), `"version"`) {
		return true, "GET /api/v1/status/buildinfo returned Prometheus build info", "curl -sSk " + base + "/api/v1/status/buildinfo"
	}
	return false, "", ""
}

func probeCouchDB(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"couchdb"`) && strings.Contains(strings.ToLower(string(body)), "welcome") {
		return true, "GET / returned CouchDB welcome JSON", "curl -sSk " + base + "/"
	}
	return false, "", ""
}

func probeDockerRegistry(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/v2/_catalog", nil)
	if ok && status == http.StatusOK && strings.Contains(string(body), `"repositories"`) {
		return true, "GET /v2/_catalog returned the registry repository listing without authentication", "curl -sSk " + base + "/v2/_catalog"
	}
	return false, "", ""
}

func probeGrafana(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/api/admin/settings", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, `"auth")`) || strings.Contains(lower, `"basic"`) || strings.Contains(lower, `"database"`) {
		return true, "GET /api/admin/settings returned Grafana admin settings without authentication", "curl -sSk " + base + "/api/admin/settings"
	}
	return false, "", ""
}

func probeMinIO(ctx context.Context, host string, port int) (bool, string, string) {
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	body, status, _, ok := svcGet(ctx, base+"/", nil)
	if !ok || status != http.StatusOK {
		return false, "", ""
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "<listbucketresult") || (strings.Contains(lower, "<name>") && strings.Contains(lower, "<key>")) {
		return true, "GET / returned an anonymous MinIO/S3 bucket listing", "curl -sSk " + base + "/"
	}
	return false, "", ""
}

func probeAnonymousFTP(ctx context.Context, host string, port int) (bool, string, string) {
	conn, ok := dialService(ctx, host, port)
	if !ok {
		return false, "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	r := bufio.NewReader(conn)
	banner, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "220") {
		return false, "", ""
	}
	_, _ = conn.Write([]byte("USER anonymous\r\n"))
	userResp, err := r.ReadString('\n')
	if err != nil || (!strings.HasPrefix(userResp, "230") && !strings.HasPrefix(userResp, "331")) {
		return false, "", ""
	}
	_, _ = conn.Write([]byte("PASS anonymous@example.com\r\n"))
	passResp, err := r.ReadString('\n')
	if err == nil && strings.HasPrefix(passResp, "230") {
		return true, "FTP accepted anonymous login (" + strings.TrimSpace(userResp) + " / " + strings.TrimSpace(passResp) + ")",
			"curl -sS --user anonymous:anonymous@example.com ftp://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
	}
	return false, "", ""
}

func dialService(ctx context.Context, host string, port int) (net.Conn, bool) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, false
	}
	return conn, true
}

func probeGRPC(ctx context.Context, host string, port int) (bool, string, string) {
	preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	try := func(useTLS bool) bool {
		conn, ok := dialService(ctx, host, port)
		if !ok {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if useTLS {
			tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // service fingerprint probe
			if err := tc.HandshakeContext(ctx); err != nil {
				return false
			}
			conn = tc
		}
		if _, err := conn.Write(preface); err != nil {
			return false
		}
		hdr := make([]byte, 9)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return false
		}
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		// Frame type 0x04 is SETTINGS; a server that speaks HTTP/2 answers the
		// client preface with its own SETTINGS frame.
		return hdr[3] == 0x04 && length <= 1<<20
	}
	tlsMode := false
	if !try(false) {
		if !try(true) {
			return false, "", ""
		}
		tlsMode = true
	}
	repro := "printf 'PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n' | nc " + host + " " + strconv.Itoa(port)
	if tlsMode {
		repro = "openssl s_client -alpn h2 -connect " + addr + " </dev/null"
	}
	return true, "HTTP/2 SETTINGS frame received after the client connection preface (gRPC/HTTP2 service reachable)", repro
}

func probeSNMP(ctx context.Context, host string, port int) (bool, string, string) {
	// BER-encoded SNMPv1 GetRequest for 1.3.6.1.2.1.1.1.0 (sysDescr.0) with the
	// default "public" community string.
	packet := []byte{
		0x30, 0x26,
		0x02, 0x01, 0x00,
		0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
		0xa0, 0x19,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x00,
		0x30, 0x0e,
		0x30, 0x0c,
		0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
		0x05, 0x00,
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(packet); err != nil {
		return false, "", ""
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n < 20 || buf[0] != 0x30 {
		return false, "", ""
	}
	resp := buf[:n]
	if !bytes.Contains(resp, []byte("public")) && !bytes.Contains(resp, []byte{0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'}) {
		return false, "", ""
	}
	return true, "SNMP agent answered a sysDescr.0 GetRequest with community \"public\"", "snmpwalk -v1 -c public " + host + " 1.3.6.1.2.1.1.1.0"
}

func probeSOAP(ctx context.Context, host string, port int, tlsMode bool) (bool, string, string) {
	scheme := "http"
	if tlsMode {
		scheme = "https"
	}
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	for _, p := range []string{"/?wsdl", "/wsdl", "/service?wsdl", "/soap?wsdl", "/webservice?wsdl"} {
		body, status, _, ok := svcGet(ctx, base+p, nil)
		if !ok || status != http.StatusOK {
			continue
		}
		lower := strings.ToLower(string(body))
		if strings.Contains(lower, "definitions") && strings.Contains(lower, "wsdl") {
			return true, "WSDL definitions document served at " + base + p, "curl -sSk '" + base + p + "'"
		}
	}
	return false, "", ""
}
