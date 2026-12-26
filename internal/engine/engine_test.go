package engine

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/scope"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

// emitSpec is one entity a fakeSource emits for a given input key.
type emitSpec struct {
	t   graph.EntityType
	key string
}

// fakeSource emits a fixed set of entities per input key, so a run is fully
// deterministic without any network or database.
type fakeSource struct {
	cap  sources.Capability
	emit map[string][]emitSpec
	ran  int
}

func (f *fakeSource) Capability() sources.Capability { return f.cap }
func (f *fakeSource) Available(sources.Env) bool     { return true }

func (f *fakeSource) Collect(_ context.Context, in graph.Entity, sink sources.Sink) error {
	f.ran++
	for _, e := range f.emit[in.Key] {
		r := sink.Entity(e.t, e.key, e.key)
		sink.Fact(r, "seen", "yes", 1.0)
	}
	return nil
}

// fakeCommitter returns the buffer's entities as produced, without a database.
// It is white-box: it reads the unexported buffer because the test is in-package.
type fakeCommitter struct{ commits int }

func (c *fakeCommitter) Commit(_ context.Context, b *Buffer, _ string, _ bool, _ int) ([]Produced, error) {
	c.commits++
	out := make([]Produced, 0, len(b.entities))
	for _, e := range b.entities {
		out = append(out, Produced{Type: e.t, Key: e.key})
	}
	return out, nil
}

// chain builds a registry where host->ip and ip->netblock, the classic recursion
// the engine exists to drive.
func chain() *sources.Registry {
	reg := sources.NewRegistry()
	reg.Register(&fakeSource{
		cap:  sources.Capability{Name: "host2ip", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
		emit: map[string][]emitSpec{"a.example.com": {{graph.TypeIP, "192.0.2.1"}}},
	})
	reg.Register(&fakeSource{
		cap:  sources.Capability{Name: "ip2net", Consumes: []graph.EntityType{graph.TypeIP}, Passive: true, Cost: 1},
		emit: map[string][]emitSpec{"192.0.2.1": {{graph.TypeNetblock, "192.0.2.0/24"}}},
	})
	return reg
}

func seedHost() []graph.Seed { return []graph.Seed{{Type: graph.TypeHost, Key: "a.example.com"}} }

func TestEngineRecurses(t *testing.T) {
	e := &Engine{Reg: chain(), Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 5}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	// host (seed) -> ip -> netblock: two entities produced beyond the seed.
	if st.Produced != 2 {
		t.Errorf("produced = %d, want 2 (ip, netblock)", st.Produced)
	}
	if st.Jobs != 3 {
		t.Errorf("jobs = %d, want 3 (host, ip, netblock)", st.Jobs)
	}
}

func TestBrakeMaxDepth(t *testing.T) {
	e := &Engine{Reg: chain(), Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 1}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	// ip is at depth 1 (enqueued); netblock would be depth 2 (refused).
	if st.Produced != 1 {
		t.Errorf("produced = %d, want 1 (ip only; netblock is past MaxDepth)", st.Produced)
	}
}

func TestBrakeBudget(t *testing.T) {
	e := &Engine{Reg: chain(), Committer: &fakeCommitter{}, Brake: Brake{Budget: 1}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	// One unit of budget: only the host's source runs; the ip is never worked.
	if st.Collects != 1 {
		t.Errorf("collects = %d, want 1 (budget stops after the first)", st.Collects)
	}
	if st.BudgetUsed != 1 {
		t.Errorf("budget used = %d, want 1", st.BudgetUsed)
	}
}

func TestBrakeFanout(t *testing.T) {
	reg := sources.NewRegistry()
	reg.Register(&fakeSource{
		cap: sources.Capability{Name: "fanout", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
		emit: map[string][]emitSpec{"a.example.com": {
			{graph.TypeIP, "192.0.2.1"}, {graph.TypeIP, "192.0.2.2"}, {graph.TypeIP, "192.0.2.3"},
		}},
	})
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 5, MaxFanout: 1}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if st.Produced != 1 {
		t.Errorf("produced = %d, want 1 (fan-out capped at 1)", st.Produced)
	}
}

func TestPassiveOnlySkipsActive(t *testing.T) {
	reg := sources.NewRegistry()
	reg.Register(&fakeSource{
		cap:  sources.Capability{Name: "active", Consumes: []graph.EntityType{graph.TypeHost}, Passive: false, Cost: 1},
		emit: map[string][]emitSpec{"a.example.com": {{graph.TypeIP, "192.0.2.1"}}},
	})
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 5}, PassiveOnly: true}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if st.Collects != 0 {
		t.Errorf("collects = %d, want 0 (active source skipped in passive-only)", st.Collects)
	}
}

// cacheCommitter adds the optional source-cache interface to the in-memory
// committer so cache behaviour can be tested without a database.
type cacheCommitter struct {
	fakeCommitter
	entries map[string][]byte
}

func (c *cacheCommitter) GetCached(_ context.Context, source, inputKey string) ([]byte, bool, error) {
	data, ok := c.entries[source+"|"+inputKey]
	return data, ok, nil
}

func (c *cacheCommitter) PutCached(_ context.Context, source, inputKey string, _ time.Duration, payload []byte) error {
	if c.entries == nil {
		c.entries = map[string][]byte{}
	}
	c.entries[source+"|"+inputKey] = append([]byte(nil), payload...)
	return nil
}

// parallelSource records how many Collect calls overlap and can sleep to simulate
// a slow network call. It is safe for concurrent workers.
type parallelSource struct {
	cap      sources.Capability
	delay    time.Duration
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	calls    atomic.Int32
}

func (p *parallelSource) Capability() sources.Capability { return p.cap }
func (p *parallelSource) Available(sources.Env) bool     { return true }
func (p *parallelSource) Collect(context.Context, graph.Entity, sources.Sink) error {
	n := p.inFlight.Add(1)
	for {
		m := p.maxSeen.Load()
		if n <= m || p.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	p.calls.Add(1)
	time.Sleep(p.delay)
	p.inFlight.Add(-1)
	return nil
}

func TestConcurrentWorkersRunSourcesInParallel(t *testing.T) {
	// One seed with four sources: serial execution would take 4 * 80ms; the worker
	// pool should overlap them.
	reg := sources.NewRegistry()
	for i := 0; i < 4; i++ {
		reg.Register(&parallelSource{
			cap:   sources.Capability{Name: "slow", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
			delay: 80 * time.Millisecond,
		})
	}
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 3}, Concurrency: 4}
	start := time.Now()
	st, err := e.Run(context.Background(), seedHost())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if st.Collects != 4 {
		t.Fatalf("collects = %d, want 4", st.Collects)
	}
	if elapsed > 220*time.Millisecond {
		t.Errorf("4 parallel 80ms sources took %v; expected them to overlap", elapsed)
	}
}

func TestConcurrentBudgetIsStrict(t *testing.T) {
	reg := sources.NewRegistry()
	reg.Register(&parallelSource{
		cap:   sources.Capability{Name: "slow", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
		delay: 10 * time.Millisecond,
	})
	seeds := make([]graph.Seed, 20)
	for i := range seeds {
		seeds[i] = graph.Seed{Type: graph.TypeHost, Key: "h" + string(rune('a'+i)) + ".example.com"}
	}
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{Budget: 3, MaxDepth: 3}, Concurrency: 8}
	st, err := e.Run(context.Background(), seeds)
	if err != nil {
		t.Fatal(err)
	}
	if st.BudgetUsed != 3 || st.Collects != 3 {
		t.Errorf("budget under concurrency: used=%d collects=%d, want 3 and 3", st.BudgetUsed, st.Collects)
	}
}

func TestConcurrentWorkersProcessManyEntities(t *testing.T) {
	reg := sources.NewRegistry()
	src := &parallelSource{
		cap:   sources.Capability{Name: "slow", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
		delay: 60 * time.Millisecond,
	}
	reg.Register(src)
	seeds := make([]graph.Seed, 8)
	for i := range seeds {
		seeds[i] = graph.Seed{Type: graph.TypeHost, Key: "h" + string(rune('a'+i)) + ".example.com"}
	}
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 3}, Concurrency: 4}
	start := time.Now()
	st, err := e.Run(context.Background(), seeds)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if st.Jobs != 8 || st.Collects != 8 {
		t.Fatalf("stats = %+v, want 8 jobs and 8 collects", st)
	}
	if src.maxSeen.Load() < 2 {
		t.Errorf("max concurrent collects = %d, want overlap", src.maxSeen.Load())
	}
	if elapsed > 400*time.Millisecond {
		t.Errorf("8 tasks across 4 workers took %v; expected overlap", elapsed)
	}
}

func TestPassiveSourceResultIsCachedAndReplayed(t *testing.T) {
	reg := sources.NewRegistry()
	first := &fakeSource{
		cap: sources.Capability{Name: "passive", Consumes: []graph.EntityType{graph.TypeHost},
			Passive: true, Cost: 1, CacheTTL: time.Hour},
		emit: map[string][]emitSpec{"a.example.com": {{graph.TypeIP, "192.0.2.1"}}},
	}
	reg.Register(first)
	cc := &cacheCommitter{}
	e := &Engine{Reg: reg, Committer: cc, Brake: Brake{MaxDepth: 5}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if st.Collects != 1 || st.CacheHits != 0 || first.ran != 1 {
		t.Fatalf("first run: stats=%+v ran=%d, want one live collect", st, first.ran)
	}

	// A second run with a fresh source instance and the same cache must not call
	// the source, must consume no budget and must still yield the produced entity.
	second := &fakeSource{
		cap:  first.cap,
		emit: first.emit,
	}
	reg2 := sources.NewRegistry()
	reg2.Register(second)
	e2 := &Engine{Reg: reg2, Committer: cc, Brake: Brake{MaxDepth: 5}}
	st2, err := e2.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if second.ran != 0 {
		t.Errorf("cached source ran %d times, want 0", second.ran)
	}
	if st2.CacheHits != 1 || st2.Collects != 0 || st2.BudgetUsed != 0 {
		t.Errorf("second run stats = %+v, want one cache hit and no live work", st2)
	}
	if st2.Produced != 1 || st2.Jobs != 2 {
		t.Errorf("second run should replay and work the cached entity: %+v", st2)
	}
}

func TestCacheBufferRoundTrip(t *testing.T) {
	b := NewBuffer()
	self := b.Entity(graph.TypeHost, "a.example.com", "a.example.com")
	ip := b.Entity(graph.TypeIP, "192.0.2.1", "192.0.2.1")
	b.Fact(self, "seen", "yes", 0.8)
	b.Edge(self, ip, graph.RelResolvesTo, 1.0)
	data, err := encodeBuffer(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeBuffer(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.entities) != 2 || len(got.facts) != 1 || len(got.edges) != 1 {
		t.Fatalf("decoded buffer = %d entities, %d facts, %d edges", len(got.entities), len(got.facts), len(got.edges))
	}
	if got.entities[0].key != "a.example.com" || got.entities[1].t != graph.TypeIP {
		t.Errorf("entities = %+v", got.entities)
	}
	if got.facts[0].on != self || got.facts[0].key != "seen" || got.facts[0].confidence != 0.8 {
		t.Errorf("facts = %+v", got.facts)
	}
	if got.edges[0].from != self || got.edges[0].to != ip || got.edges[0].rel != graph.RelResolvesTo {
		t.Errorf("edges = %+v", got.edges)
	}
}

func TestScopeBlocksOutOfScopeSeedsAndTargets(t *testing.T) {
	policy, err := scope.Parse([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	urlSrc := &fakeSource{
		cap:  sources.Capability{Name: "url", Consumes: []graph.EntityType{graph.TypeURL}, Passive: true, Cost: 1},
		emit: map[string][]emitSpec{},
	}
	hostSrc := &fakeSource{
		cap: sources.Capability{Name: "host", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
		emit: map[string][]emitSpec{
			"a.example.com": {
				{graph.TypeURL, "https://a.example.com/in"},
				{graph.TypeURL, "https://out-of-scope.test/in"},
			},
		},
	}
	reg := sources.NewRegistry()
	reg.Register(hostSrc)
	reg.Register(urlSrc)
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 5}, Scope: policy}
	seeds := append(seedHost(), graph.Seed{Type: graph.TypeHost, Key: "evil.test"})
	st, err := e.Run(context.Background(), seeds)
	if err != nil {
		t.Fatal(err)
	}
	// evil.test is dropped as a seed, and out-of-scope.test is never enqueued for
	// the URL source, so only the host and the one in-scope URL are worked.
	if st.Jobs != 2 {
		t.Errorf("jobs = %d, want 2 (in-scope host and URL)", st.Jobs)
	}
	if urlSrc.ran != 1 {
		t.Errorf("URL source ran %d times, want 1 (out-of-scope URL blocked)", urlSrc.ran)
	}
}

func TestDedupAcrossSources(t *testing.T) {
	reg := sources.NewRegistry()
	// Two sources on host both produce the same ip; it must be enqueued once.
	for _, name := range []string{"a", "b"} {
		reg.Register(&fakeSource{
			cap:  sources.Capability{Name: name, Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1},
			emit: map[string][]emitSpec{"a.example.com": {{graph.TypeIP, "192.0.2.1"}}},
		})
	}
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, Brake: Brake{MaxDepth: 5}}
	st, err := e.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if st.Produced != 1 {
		t.Errorf("produced = %d, want 1 (same ip from two sources deduped)", st.Produced)
	}
}
