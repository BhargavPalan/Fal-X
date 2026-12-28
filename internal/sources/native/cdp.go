package native

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"time"
)

// cdpConn is a minimal WebSocket client for Chrome DevTools Protocol.
type cdpConn struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
	next int64
}

func dialCDP(ctx context.Context, wsURL string) (*cdpConn, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("unsupported websocket scheme %q", u.Scheme)
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "wss" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true}) //nolint:gosec // local Chrome debugging endpoint
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := u.RequestURI()
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("websocket handshake HTTP %d", resp.StatusCode)
	}
	return &cdpConn{conn: conn, r: r}, nil
}

func (c *cdpConn) Close() error { return c.conn.Close() }

func (c *cdpConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var header [14]byte
	h := 2
	header[0] = 0x80 | opcode
	n := len(payload)
	switch {
	case n < 126:
		header[1] = 0x80 | byte(n)
	case n <= 0xffff:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		h = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		h = 10
	}
	mask := [4]byte{}
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(header[h:h+4], mask[:])
	h += 4
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write(header[:h]); err != nil {
		return err
	}
	_, err := c.conn.Write(masked)
	return err
}

func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	return err
}

// readMessage returns one text/binary message, handling fragmentation and
// control frames. It is safe for the synchronous CDP request/response pattern
// used here (events are returned as data too).
func (c *cdpConn) readMessage() ([]byte, error) {
	var out []byte
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		var hdr [2]byte
		if err := readFull(c.r, hdr[:]); err != nil {
			return nil, err
		}
		fin := hdr[0]&0x80 != 0
		opcode := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		n := uint64(hdr[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if err := readFull(c.r, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if err := readFull(c.r, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > 16<<20 {
			return nil, fmt.Errorf("websocket message too large: %d", n)
		}
		var mask [4]byte
		if masked {
			if err := readFull(c.r, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if err := readFull(c.r, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch opcode {
		case 0x8:
			return nil, io.EOF
		case 0x9:
			_ = c.writeFrame(0xA, payload)
			continue
		case 0xA:
			continue
		case 0x0:
			out = append(out, payload...)
		case 0x1, 0x2:
			out = append(out, payload...)
		default:
			continue
		}
		if fin {
			return out, nil
		}
	}
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *cdpConn) call(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	c.wmu.Lock()
	c.next++
	id := c.next
	c.wmu.Unlock()
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := c.writeFrame(0x1, raw); err != nil {
		return nil, err
	}
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msgRaw, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		var msg cdpMessage
		if json.Unmarshal(msgRaw, &msg) != nil || msg.ID != id {
			continue
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("cdp %s: %s", method, msg.Error.Message)
		}
		return msg.Result, nil
	}
}

// cdpManager owns one headless Chrome process for a scan. Pages are separate
// targets created through the HTTP debugging endpoint.
type cdpManager struct {
	port int
	base string
	cmd  *exec.Cmd
}

func startCDPChrome(ctx context.Context, chromePath string) (*cdpManager, error) {
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "falx-chrome-*")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-extensions", "--disable-sync", "--metrics-recording-only",
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--user-data-dir=" + dir,
		"about:blank",
	}
	cmd := exec.CommandContext(ctx, chromePath, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	}()
	m := &cdpManager{port: port, base: fmt.Sprintf("http://127.0.0.1:%d", port), cmd: cmd}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			_ = cmd.Process.Kill()
			return nil, ctx.Err()
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, m.base+"/json/version", nil)
		if reqErr != nil {
			break
		}
		resp, err := http.DefaultClient.Do(req) //nolint:gosec // local debugging endpoint
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return m, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	return nil, fmt.Errorf("chrome debugging endpoint did not start")
}

func freePort() (int, error) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (m *cdpManager) newPage(ctx context.Context, rawURL string) (*cdpConn, func(), error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, m.base+"/json/new?"+url.QueryEscape(rawURL), nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	var target struct {
		ID                   string `json:"id"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&target); err != nil {
		return nil, nil, err
	}
	if target.WebSocketDebuggerURL == "" {
		return nil, nil, fmt.Errorf("new target returned no websocket URL")
	}
	conn, err := dialCDP(ctx, target.WebSocketDebuggerURL)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		_ = conn.Close()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, m.base+"/json/close/"+target.ID, nil)
		if req != nil {
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	return conn, cleanup, nil
}
