package native

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

const browserHookJS = `
(function(){
  if (window.__falx) return;
  var state = window.__falx = {alerts:[], network:[], handlers:[], targetBlank:0};
  ['alert','confirm','prompt'].forEach(function(name){
    window[name] = function(){ state.alerts.push(name + ':' + Array.prototype.join.call(arguments, ' ')); return name === 'confirm'; };
  });
  var add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function(type, listener, opts){
    if (this === window && type === 'message' && typeof listener === 'function') {
      try { state.handlers.push(String(listener).slice(0, 4000)); } catch(e) {}
    }
    return add.call(this, type, listener, opts);
  };
  var ofetch = window.fetch;
  if (ofetch) {
    window.fetch = function(input, init){
      try { state.network.push({method:(init && init.method) || 'GET', url:String(input), body:String((init && init.body) || '')}); } catch(e) {}
      return ofetch.apply(this, arguments);
    };
  }
  var xopen = XMLHttpRequest.prototype.open;
  var xsend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(method, url){ this.__falx = {method:String(method), url:String(url)}; return xopen.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(body){ try { if (this.__falx) state.network.push({method:this.__falx.method, url:this.__falx.url, body:String(body || '')}); } catch(e) {} return xsend.apply(this, arguments); };
})();
`

const browserCollectJS = `(async function(){
  var out = {url:location.href, html:document.documentElement ? document.documentElement.outerHTML : '', local:{}, session:{}, indexed:{}, alerts:[], network:[], handlers:[], targetBlank:0, title:document.title};
  try { out.alerts = (window.__falx && window.__falx.alerts) || []; } catch(e) {}
  try { out.network = (window.__falx && window.__falx.network) || []; } catch(e) {}
  try { out.handlers = (window.__falx && window.__falx.handlers) || []; } catch(e) {}
  try {
    for (var i=0;i<localStorage.length;i++) { var k=localStorage.key(i); out.local[k]=String(localStorage.getItem(k)); }
  } catch(e) {}
  try {
    for (var j=0;j<sessionStorage.length;j++) { var sk=sessionStorage.key(j); out.session[sk]=String(sessionStorage.getItem(sk)); }
  } catch(e) {}
  try { out.targetBlank = document.querySelectorAll('a[target="_blank"]:not([rel*="noopener"])').length; } catch(e) {}
  try {
    if (indexedDB.databases) {
      var dbs = await indexedDB.databases();
      for (var d=0; d<dbs.length && d<10; d++) {
        var name = dbs[d].name || '';
        var vals = [];
        try {
          var db = await new Promise(function(resolve,reject){ var req=indexedDB.open(name); req.onsuccess=function(){resolve(req.result)}; req.onerror=function(){reject(req.error)}; });
          var names = Array.prototype.slice.call(db.objectStoreNames).slice(0,10);
          for (var s=0; s<names.length; s++) {
            var tx = db.transaction(names[s], 'readonly');
            var store = tx.objectStore(names[s]);
            var all = await new Promise(function(resolve){ var req=store.getAll(); req.onsuccess=function(){resolve(req.result)}; req.onerror=function(){resolve([])}; });
            for (var a=0; a<all.length && a<50; a++) { try { vals.push(JSON.stringify(all[a])); } catch(e) {} }
          }
          db.close();
        } catch(e) {}
        out.indexed[name] = vals.slice(0,50);
      }
    }
  } catch(e) {}
  return out;
})()`

type browserNetworkCall struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Body   string `json:"body"`
}

type browserInspection struct {
	URL         string               `json:"url"`
	HTML        string               `json:"html"`
	Local       map[string]string    `json:"local"`
	Session     map[string]string    `json:"session"`
	Indexed     map[string][]string  `json:"indexed"`
	Alerts      []string             `json:"alerts"`
	Network     []browserNetworkCall `json:"network"`
	Handlers    []string             `json:"handlers"`
	TargetBlank int                  `json:"targetBlank"`
	Title       string               `json:"title"`
	Screenshot  string               `json:"-"`
}

func (b *Browser) inspectCDP(ctx context.Context, rawURL string) (*browserInspection, error) {
	chrome := b.ChromePath
	if chrome == "" {
		p, ok := findChromeBinary()
		if !ok {
			return nil, fmt.Errorf("chrome not found")
		}
		chrome = p
	}
	b.cdpMu.Lock()
	defer b.cdpMu.Unlock()
	if b.cdpMgr == nil && b.cdpErr == nil {
		b.cdpMgr, b.cdpErr = startCDPChrome(ctx, chrome)
	}
	if b.cdpErr != nil {
		return nil, b.cdpErr
	}
	conn, cleanup, err := b.cdpMgr.newPage(ctx, "about:blank")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if _, err := conn.call(ctx, "Page.enable", nil); err != nil {
		return nil, err
	}
	if _, err := conn.call(ctx, "Runtime.enable", nil); err != nil {
		return nil, err
	}
	if _, err := conn.call(ctx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": browserHookJS}); err != nil {
		return nil, err
	}
	navRes, err := conn.call(ctx, "Page.navigate", map[string]any{"url": rawURL})
	if err != nil {
		return nil, err
	}
	_ = navRes
	waitJS := `new Promise(function(resolve){if(document.readyState==='complete'){resolve(true);return;}window.addEventListener('load',function(){resolve(true);},{once:true});setTimeout(function(){resolve(false);},5000);})`
	if _, err := conn.call(ctx, "Runtime.evaluate", map[string]any{"expression": waitJS, "awaitPromise": true, "returnByValue": true}); err != nil {
		return nil, err
	}
	out, err := b.collectPage(ctx, conn)
	if err != nil {
		return nil, err
	}
	out.Screenshot = b.saveScreenshot(ctx, conn, rawURL)
	return out, nil
}

func (b *Browser) collectPage(ctx context.Context, conn *cdpConn) (*browserInspection, error) {
	raw, err := conn.call(ctx, "Runtime.evaluate", map[string]any{
		"expression": browserCollectJS, "awaitPromise": true, "returnByValue": true,
	})
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails json.RawMessage `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	if len(envelope.Result.Value) == 0 || string(envelope.Result.Value) == "null" {
		return nil, fmt.Errorf("runtime.evaluate returned no value")
	}
	var out browserInspection
	if err := json.Unmarshal(envelope.Result.Value, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (b *Browser) saveScreenshot(ctx context.Context, conn *cdpConn, rawURL string) string {
	env := sources.EnvFromContext(ctx)
	dir := strings.TrimSpace(env.ArtifactDir)
	if dir == "" {
		return ""
	}
	raw, err := conn.call(ctx, "Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true})
	if err != nil {
		return ""
	}
	var res struct {
		Data string `json:"data"`
	}
	if json.Unmarshal(raw, &res) != nil || res.Data == "" {
		return ""
	}
	data, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > 8<<20 {
		return ""
	}
	sum := sha256.Sum256([]byte(rawURL))
	name := "browser-" + hex.EncodeToString(sum[:8]) + ".png"
	fullDir := filepath.Join(dir, "evidence", "screenshots")
	if err := os.MkdirAll(fullDir, 0o700); err != nil {
		return ""
	}
	path := filepath.Join(fullDir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return ""
	}
	return path
}

var tokenStorageKey = regexp.MustCompile(`(?i)(token|auth|jwt|session)`)

// browserStorageSecrets scans localStorage, sessionStorage and IndexedDB values
// for the same high-confidence credential shapes used on HTTP responses.
func (b *Browser) browserStorageSecrets(in graph.Entity, ins *browserInspection, sink sources.Sink) {
	type bucket struct {
		name string
		vals map[string]string
	}
	buckets := []bucket{{"localStorage", ins.Local}, {"sessionStorage", ins.Session}}
	for _, bkt := range buckets {
		for key, value := range bkt.vals {
			if tokenStorageKey.MatchString(key) && len(strings.TrimSpace(value)) >= 8 {
				if b.once("browser-token:" + in.Key + ":" + bkt.name + ":" + key) {
					recordWebFinding(sink, sink.Entity(graph.TypeURL, in.Key, in.Key), "medium browser-token-storage "+key, "browser_token_storage",
						bkt.name+" key "+key+" holds an authentication token readable by JavaScript",
						"# Move the token to an HttpOnly Secure SameSite cookie or shorten its lifetime", 0.65)
				}
			}
			for _, sp := range secretPatterns {
				loc := sp.re.FindString(value)
				if loc == "" {
					continue
				}
				if !b.once("browser-secret:" + in.Key + ":" + sp.name + ":" + key) {
					continue
				}
				recordWebFinding(sink, sink.Entity(graph.TypeURL, in.Key, in.Key), "high browser-storage-secret "+sp.name, "browser_storage_secret",
					bkt.name+" key "+key+" contains a "+sp.name+" credential (redacted: "+redact(loc)+")",
					"# Inspect "+bkt.name+" in browser developer tools for key "+key, 0.8)
			}
		}
	}
	for dbName, values := range ins.Indexed {
		for _, value := range values {
			for _, sp := range secretPatterns {
				loc := sp.re.FindString(value)
				if loc == "" {
					continue
				}
				if !b.once("browser-secret:" + in.Key + ":" + sp.name + ":indexed:" + dbName) {
					continue
				}
				recordWebFinding(sink, sink.Entity(graph.TypeURL, in.Key, in.Key), "high browser-storage-secret "+sp.name, "browser_storage_secret",
					"IndexedDB "+dbName+" contains a "+sp.name+" credential (redacted: "+redact(loc)+")",
					"# Inspect IndexedDB database "+dbName+" in browser developer tools", 0.78)
			}
		}
	}
}

func (b *Browser) browserNetwork(ctx context.Context, in graph.Entity, sink sources.Sink, ins *browserInspection) {
	u, err := url.Parse(in.Key)
	if err != nil {
		return
	}
	for _, call := range ins.Network {
		if call.URL == "" {
			continue
		}
		abs := call.URL
		if strings.HasPrefix(abs, "/") {
			abs = u.Scheme + "://" + u.Host + abs
		} else if !strings.Contains(abs, "://") {
			continue
		}
		cu, err := url.Parse(abs)
		if err != nil || !strings.EqualFold(cu.Host, u.Host) {
			continue
		}
		if !b.once("browser-net:" + in.Key + ":" + call.Method + ":" + abs) {
			continue
		}
		ent := sink.Entity(graph.TypeURL, abs, abs)
		sink.Fact(ent, "observed_method", call.Method, 0.7)
		if call.Body != "" {
			sink.Fact(ent, "observed_body", truncate(call.Body, 2<<10), 0.6)
		}
	}
}

func (b *Browser) browserClientIssues(in graph.Entity, ins *browserInspection, sink sources.Sink) {
	origin := ""
	if u, err := url.Parse(in.Key); err == nil {
		origin = u.Scheme + "://" + u.Host
	}
	for _, h := range ins.Handlers {
		if strings.Contains(h, ".origin") || strings.Contains(h, "event.origin") || strings.Contains(h, "e.origin") {
			continue
		}
		if !b.once("browser-postmessage:" + origin) {
			continue
		}
		recordWebFinding(sink, sink.Entity(graph.TypeURL, in.Key, in.Key), "low postmessage-origin-missing", "postmessage_origin",
			"a window message listener does not reference event.origin; cross-origin messages may be trusted",
			"# In browser devtools inspect the window 'message' handler and verify origin validation", 0.55)
	}
	if ins.TargetBlank > 0 {
		if b.once("browser-opener:" + origin) {
			recordWebFinding(sink, sink.Entity(graph.TypeURL, in.Key, in.Key), "low reverse-tabnabbing", "reverse_tabnabbing",
				fmt.Sprintf("%d link(s) with target=_blank lack rel=noopener", ins.TargetBlank),
				"# Add rel=\"noopener noreferrer\" to target=_blank links", 0.7)
		}
	}
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}
