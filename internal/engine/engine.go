// Package engine is the self-driving recon scheduler. It starts from seed
// entities, runs every source that consumes an entity's type, writes what they
// find into the graph, and feeds the newly discovered entities back in, so an IP
// found in a DNS record gets scanned and a certificate SAN gets resolved without a
// second command.
//
// Recursion is bounded by the brake (seed distance, a global cost budget and a
// per-collect fan-out cap). An optional scope allowlist additionally restricts
// which network targets may be seeded or enqueued, and a rate limit paces source
// calls. Both are checked before work is dispatched.
//
// Work is dispatched to a worker pool as per-source tasks, so a single seed's
// slow network calls run in parallel and do not serialize the whole run.
package engine

import (
	"context"
	"runtime"
	"sync"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/logging"
	"github.com/BhargavPalan/Fal-X/internal/scope"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// Brake bounds recursion. A zero field means that dimension is unbounded.
type Brake struct {
	// MaxDepth is the furthest an entity may be from a seed, in hops.
	MaxDepth int
	// Budget is the total cost units a run may spend across all sources.
	Budget int
	// MaxFanout caps how many new entities one Collect may enqueue.
	MaxFanout int
}

// Produced is a distinct entity a source emitted, returned by a committer so the
// engine can enqueue it.
type Produced struct {
	Type graph.EntityType
	Key  string
}

// Committer writes a buffer's emissions to the graph as the tenant and returns the
// entities produced. It is an interface so the engine can be tested without a
// database.
type Committer interface {
	Commit(ctx context.Context, b *Buffer, source string, passive bool, seedDistance int) ([]Produced, error)
}

// Stats is a summary of what a run did.
type Stats struct {
	Jobs       int // entities dequeued and worked
	Collects   int // source runs attempted
	CacheHits  int // passive source results served from the source cache
	Produced   int // distinct new entities enqueued
	BudgetUsed int
	Errors     int // source failures (not fatal)
	// Coverage counters explain what did not run: sources skipped because their
	// tool/key was unavailable, because the mode disallowed them, or because the
	// depth, budget or scope brake stopped them.
	SkippedUnavailable int
	SkippedMode        int
	SkippedScope       int
	SkippedDepth       int
	SkippedFanout      int
	BudgetCut          int
	// SourceRuns counts successful or attempted collects by source name.
	SourceRuns map[string]int
}

// Engine runs the recursive scheduler.
type Engine struct {
	Reg         *sources.Registry
	Committer   Committer
	Brake       Brake
	Env         sources.Env
	PassiveOnly bool
	// Full enables heavy sources (full port scans, brute force, active web checks).
	// Off keeps an active scan fast.
	Full bool
	// Scope is the explicit allowlist of hosts, domains, URLs and addresses the
	// run may touch. Nil or empty allows everything (seed-only behaviour).
	Scope *scope.Policy
	// RateLimit caps source calls per second across the run; zero is unlimited.
	RateLimit float64
	// Concurrency is the number of parallel workers running source collects. Zero
	// or one runs serially. Use DefaultConcurrency for a machine-sized pool.
	Concurrency int
}

// DefaultConcurrency returns a machine-sized worker count for I/O-bound source
// work, bounded so a large host does not spawn an unreasonable number of sockets.
func DefaultConcurrency() int {
	n := runtime.NumCPU() * 4
	if n < 8 {
		n = 8
	}
	if n > 64 {
		n = 64
	}
	return n
}

type job struct {
	t     graph.EntityType
	key   string
	depth int
}

// task is one source applied to one entity, the unit workers execute.
type task struct {
	entity job
	src    sources.Source
	cap    sources.Capability
}

func visitKey(t graph.EntityType, key string) string { return string(t) + "\x00" + key }

// networkIdentity reports whether an entity type names a network target that must
// fall inside explicit scope. Derived artefacts (addresses resolved from an
// in-scope host, certificates, technologies) are not re-checked here.
func networkIdentity(t graph.EntityType) bool {
	switch t {
	case graph.TypeHost, graph.TypeDomain, graph.TypeURL, graph.TypeEmail, graph.TypeASN:
		return true
	}
	return false
}

// scheduler coordinates the entity and task queues between workers.
type scheduler struct {
	mu       sync.Mutex
	cond     *sync.Cond
	entities []job
	tasks    []task
	visited  map[string]bool
	// pending counts queued or running entities and tasks, so workers know when
	// the whole run is finished.
	pending int
	err     error
}

// Run drives the scheduler from the seeds until the queue drains, the budget is
// spent, or the context is cancelled. A source failure is recorded and the run
// continues; only a commit (database) failure is fatal.
func (e *Engine) Run(ctx context.Context, seeds []graph.Seed) (Stats, error) {
	var stats Stats
	var statsMu sync.Mutex
	update := func(fn func(*Stats)) {
		statsMu.Lock()
		fn(&stats)
		statsMu.Unlock()
	}

	// Carry the environment on the context so a keyed source can read its credential
	// in Collect, which the Source interface does not pass directly, and so
	// target-facing HTTP clients also enforce the run's scope on redirects.
	env := e.Env
	if env.Scope == nil {
		env.Scope = e.Scope
	}
	ctx = sources.WithEnv(ctx, env)

	// Write the seeds at distance 0 and enqueue only the ones inside scope.
	seedBuf := NewBuffer()
	var allowed []graph.Seed
	for _, s := range seeds {
		ck, disp := graph.Canonicalize(s.Type, s.Key)
		if e.Scope != nil && !e.Scope.Allows(s.Type, ck) {
			logging.Warn("engine: skipping out-of-scope seed %s %q", s.Type, s.Key)
			continue
		}
		seedBuf.Entity(s.Type, ck, disp)
		allowed = append(allowed, graph.Seed{Type: s.Type, Key: ck})
	}
	if _, err := e.Committer.Commit(ctx, seedBuf, "seed", true, 0); err != nil {
		return stats, err
	}

	sch := &scheduler{visited: map[string]bool{}}
	sch.cond = sync.NewCond(&sch.mu)
	for _, s := range allowed {
		vk := visitKey(s.Type, s.Key)
		if sch.visited[vk] {
			continue
		}
		sch.visited[vk] = true
		sch.entities = append(sch.entities, job{t: s.Type, key: s.Key, depth: 0})
		sch.pending++
	}

	workers := e.Concurrency
	if workers <= 1 {
		workers = 1
	}
	if sch.pending == 0 {
		return stats, nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Wake any waiting workers when the context is cancelled.
	go func() {
		<-runCtx.Done()
		sch.mu.Lock()
		sch.cond.Broadcast()
		sch.mu.Unlock()
	}()

	// Pace source starts to the requested rate across all workers. Each worker
	// reserves its slot and sleeps until it is due, so calls still leave one at a
	// time while unrelated work proceeds.
	var paceMu sync.Mutex
	var nextCall time.Time
	pace := func() error {
		if e.RateLimit <= 0 {
			return nil
		}
		interval := time.Duration(float64(time.Second) / e.RateLimit)
		paceMu.Lock()
		now := time.Now()
		wait := time.Duration(0)
		if now.Before(nextCall) {
			wait = nextCall.Sub(now)
			nextCall = nextCall.Add(interval)
		} else {
			nextCall = now.Add(interval)
		}
		paceMu.Unlock()
		if wait <= 0 {
			return nil
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-runCtx.Done():
			return runCtx.Err()
		case <-timer.C:
			return nil
		}
	}

	var budgetWarnOnce sync.Once
	reserveBudget := func(cost int) bool {
		statsMu.Lock()
		defer statsMu.Unlock()
		if e.Brake.Budget > 0 && stats.BudgetUsed+cost > e.Brake.Budget {
			stats.BudgetCut++
			budgetWarnOnce.Do(func() {
				logging.Info("engine: budget of %d units spent, skipping further sources", e.Brake.Budget)
			})
			return false
		}
		stats.BudgetUsed += cost
		return true
	}
	releaseBudget := func(cost int) {
		statsMu.Lock()
		stats.BudgetUsed -= cost
		statsMu.Unlock()
	}

	// Serialize commits: they are short database transactions, while the network
	// collections whose results they write run in parallel. It also keeps custom
	// committers safe under the worker pool.
	var commitMu sync.Mutex

	// setFatal records the first unrecoverable error and stops the other workers.
	setFatal := func(err error) {
		sch.mu.Lock()
		if sch.err == nil {
			sch.err = err
		}
		sch.cond.Broadcast()
		sch.mu.Unlock()
		cancel()
	}

	// expand returns the source tasks that apply to one entity.
	expand := func(j job) []task {
		var out []task
		for _, src := range e.Reg.For(j.t) {
			c := src.Capability()
			if e.PassiveOnly && !c.Passive {
				update(func(s *Stats) { s.SkippedMode++ })
				continue
			}
			if c.Heavy && !e.Full {
				update(func(s *Stats) { s.SkippedMode++ })
				continue // heavy sources run only in full mode
			}
			if !src.Available(e.Env) {
				update(func(s *Stats) { s.SkippedUnavailable++ })
				continue
			}
			out = append(out, task{entity: j, src: src, cap: c})
		}
		return out
	}

	processTask := func(t task) {
		j, c := t.entity, t.cap
		defer func() {
			sch.mu.Lock()
			sch.pending--
			if sch.pending <= 0 {
				sch.cond.Broadcast()
			} else {
				sch.cond.Signal()
			}
			sch.mu.Unlock()
		}()

		cost := c.Cost
		if cost <= 0 {
			cost = 1
		}

		// Passive sources with a TTL reuse a fresh cached result instead of calling
		// the third party again, saving time and API quota.
		cacheStore, canCache := e.Committer.(CacheStore)
		cacheable := canCache && c.Passive && c.CacheTTL > 0
		key := cacheKey(j.t, j.key)
		var (
			buf       *Buffer
			fromCache bool
		)
		if cacheable {
			data, hit, err := cacheStore.GetCached(runCtx, c.Name, key)
			if err != nil {
				logging.Warn("engine: cache read %s on %s %q: %v", c.Name, j.t, j.key, err)
			} else if hit {
				if cb, derr := decodeBuffer(data); derr != nil {
					logging.Warn("engine: cache decode %s on %s %q: %v", c.Name, j.t, j.key, derr)
				} else {
					buf, fromCache = cb, true
				}
			}
		}

		if !fromCache {
			if runCtx.Err() != nil {
				return
			}
			if !reserveBudget(cost) {
				return
			}
			if err := pace(); err != nil {
				releaseBudget(cost)
				return
			}
			buf = NewBuffer()
			buf.Entity(j.t, j.key, j.key) // the input, so facts can attach to it
			update(func(s *Stats) {
				if s.SourceRuns == nil {
					s.SourceRuns = map[string]int{}
				}
				s.SourceRuns[c.Name]++
			})
			if err := t.src.Collect(runCtx, graph.Entity{Type: j.t, Key: j.key, SeedDistance: j.depth}, buf); err != nil {
				releaseBudget(cost)
				update(func(s *Stats) { s.Errors++ })
				logging.Warn("engine: source %s on %s %q: %v", c.Name, j.t, j.key, err)
				return
			}
			update(func(s *Stats) { s.Collects++ })
			if cacheable {
				if data, err := encodeBuffer(buf); err != nil {
					logging.Warn("engine: cache encode %s on %s %q: %v", c.Name, j.t, j.key, err)
				} else if err := cacheStore.PutCached(runCtx, c.Name, key, c.CacheTTL, data); err != nil {
					logging.Warn("engine: cache write %s on %s %q: %v", c.Name, j.t, j.key, err)
				}
			}
		} else {
			update(func(s *Stats) { s.CacheHits++ })
		}

		commitMu.Lock()
		produced, err := e.Committer.Commit(runCtx, buf, c.Name, c.Passive, j.depth+1)
		commitMu.Unlock()
		if err != nil {
			setFatal(err)
			return
		}

		sch.mu.Lock()
		if sch.err != nil || runCtx.Err() != nil {
			sch.mu.Unlock()
			return
		}
		fan := 0
		for _, p := range produced {
			if e.Brake.MaxFanout > 0 && fan >= e.Brake.MaxFanout {
				update(func(s *Stats) { s.SkippedFanout++ })
				break
			}
			ck, _ := graph.Canonicalize(p.Type, p.Key)
			if e.Scope != nil && networkIdentity(p.Type) && !e.Scope.Allows(p.Type, ck) {
				update(func(s *Stats) { s.SkippedScope++ })
				continue
			}
			vk := visitKey(p.Type, ck)
			if sch.visited[vk] {
				continue
			}
			nd := j.depth + 1
			if e.Brake.MaxDepth > 0 && nd > e.Brake.MaxDepth {
				update(func(s *Stats) { s.SkippedDepth++ })
				continue
			}
			sch.visited[vk] = true
			sch.entities = append(sch.entities, job{t: p.Type, key: ck, depth: nd})
			sch.pending++
			update(func(s *Stats) { s.Produced++ })
			fan++
		}
		if fan > 0 {
			sch.cond.Broadcast()
		}
		sch.mu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				sch.mu.Lock()
				for len(sch.tasks) == 0 && len(sch.entities) == 0 && sch.pending > 0 &&
					sch.err == nil && runCtx.Err() == nil {
					sch.cond.Wait()
				}
				if sch.err != nil || runCtx.Err() != nil {
					sch.mu.Unlock()
					return
				}
				if len(sch.tasks) > 0 {
					tk := sch.tasks[len(sch.tasks)-1]
					sch.tasks = sch.tasks[:len(sch.tasks)-1]
					sch.mu.Unlock()
					processTask(tk)
					continue
				}
				if len(sch.entities) > 0 {
					j := sch.entities[len(sch.entities)-1]
					sch.entities = sch.entities[:len(sch.entities)-1]
					sch.mu.Unlock()
					update(func(s *Stats) { s.Jobs++ })
					tasks := expand(j)
					sch.mu.Lock()
					sch.pending = sch.pending - 1 + len(tasks)
					if len(tasks) > 0 {
						sch.tasks = append(sch.tasks, tasks...)
					}
					if sch.pending <= 0 {
						sch.cond.Broadcast()
					} else if len(tasks) > 0 {
						sch.cond.Broadcast()
					}
					sch.mu.Unlock()
					continue
				}
				if sch.pending == 0 {
					sch.mu.Unlock()
					return
				}
				// Work is running on other workers; loop back to wait.
				sch.mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sch.mu.Lock()
	err := sch.err
	sch.mu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		return stats, err
	}
	if ctx.Err() != nil {
		return stats, ctx.Err()
	}
	return stats, nil
}
