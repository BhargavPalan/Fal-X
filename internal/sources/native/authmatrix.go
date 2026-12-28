package native

import (
	"context"
	"regexp"
	"strings"
	"sync"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

var authzMatrixPathRe = regexp.MustCompile(`(?i)(^|/)(admin|administrator|manage|management|internal|superuser|root|roles?|permissions?|users?|accounts?|billing|settings|tenants?)(/|\.|$)`)

// AuthMatrix compares a privileged endpoint against non-admin personas to find
// broken function-level authorization. It runs only when named personas include
// an admin-style role and at least one other role.
type AuthMatrix struct {
	mu    sync.Mutex
	hosts map[string]int
	seen  map[string]bool
}

// NewAuthMatrix returns the authorization-matrix checker.
func NewAuthMatrix() *AuthMatrix { return &AuthMatrix{} }

// Capability marks it active, heavy and consuming a URL.
func (a *AuthMatrix) Capability() sources.Capability {
	return sources.Capability{
		Name:     "native/authmatrix",
		Consumes: []graph.EntityType{graph.TypeURL},
		Produces: []graph.EntityType{graph.TypeFinding},
		Passive:  false,
		Heavy:    true,
		Cost:     2,
	}
}

// Available is always true; it uses the standard library.
func (a *AuthMatrix) Available(sources.Env) bool { return true }

const maxAuthMatrixPerHost = 8

func (a *AuthMatrix) once(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[key] {
		return false
	}
	a.seen[key] = true
	return true
}

// Collect fetches a privileged-looking URL as an admin persona and compares it
// to each non-admin persona and to an anonymous request.
func (a *AuthMatrix) Collect(ctx context.Context, in graph.Entity, sink sources.Sink) error {
	env := sources.EnvFromContext(ctx)
	var admin *sources.Persona
	var others []sources.Persona
	for i := range env.Personas {
		p := env.Personas[i]
		switch strings.ToLower(strings.TrimSpace(p.Name)) {
		case "admin", "root", "superuser", "administrator":
			if admin == nil {
				cp := p
				admin = &cp
			}
		default:
			if p.Auth != nil {
				others = append(others, p)
			}
		}
	}
	if admin == nil || admin.Auth == nil || len(others) == 0 {
		return nil
	}
	u, ok := parseWebURL(in.Key)
	if !ok || !authzMatrixPathRe.MatchString(u.Path) {
		return nil
	}
	a.mu.Lock()
	if a.hosts == nil {
		a.hosts = map[string]int{}
	}
	if a.hosts[u.Host] >= maxAuthMatrixPerHost {
		a.mu.Unlock()
		return nil
	}
	a.hosts[u.Host]++
	a.mu.Unlock()
	if !a.once("authmatrix:" + in.Key) {
		return nil
	}

	wv := NewWebVuln()
	adminCtx := authContext(ctx, admin.Auth)
	adminBody, adminStatus, _, ok := wv.get(adminCtx, in.Key)
	if !ok || adminStatus < 200 || adminStatus >= 300 || len(strings.TrimSpace(string(adminBody))) < 40 || looksLikeAuthGate(adminBody) {
		return nil
	}
	for _, p := range others {
		ctx2 := authContext(ctx, p.Auth)
		body, status, _, ok := wv.get(ctx2, in.Key)
		if !ok || status < 200 || status >= 300 || len(strings.TrimSpace(string(body))) < 40 || looksLikeAuthGate(body) {
			continue
		}
		if !similarBodies(adminBody, body) {
			continue
		}
		self := sink.Entity(graph.TypeURL, in.Key, in.Key)
		recordWebFinding(sink, self, "high broken-function-level-authorization "+u.Path, "broken_function_level_authorization",
			"admin persona "+admin.Name+" and non-admin persona "+p.Name+" both received HTTP "+itoa(status)+" with matching content at "+u.Path,
			"# Replay "+in.Key+" with the "+p.Name+" session and compare it to the admin session", 0.82)
		break
	}
	anonBody, anonStatus, _, anonOK := NewWebVuln().getWithoutAuth(in.Key)
	if anonOK && anonStatus >= 200 && anonStatus < 300 && len(strings.TrimSpace(string(anonBody))) >= 40 &&
		!looksLikeAuthGate(anonBody) && similarBodies(adminBody, anonBody) {
		self := sink.Entity(graph.TypeURL, in.Key, in.Key)
		recordWebFinding(sink, self, "high anonymous-admin-access "+u.Path, "authentication_bypass",
			"unauthenticated request returned HTTP "+itoa(anonStatus)+" with content matching admin persona "+admin.Name,
			"curl -sSk '"+in.Key+"'", 0.8)
	}
	return nil
}

func authContext(ctx context.Context, auth *sources.Auth) context.Context {
	env := sources.EnvFromContext(ctx)
	env.Auth = auth
	return sources.WithEnv(ctx, env)
}
