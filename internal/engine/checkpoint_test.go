package engine

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
	"github.com/BhargavPalan/Fal-X/internal/sources"
)

type blockSource struct {
	started atomic.Bool
}

func (b *blockSource) Capability() sources.Capability {
	return sources.Capability{Name: "block", Consumes: []graph.EntityType{graph.TypeHost}, Passive: true, Cost: 1}
}
func (b *blockSource) Available(sources.Env) bool { return true }
func (b *blockSource) Collect(ctx context.Context, _ graph.Entity, sink sources.Sink) error {
	b.started.Store(true)
	<-ctx.Done()
	return ctx.Err()
}

func TestCheckpointResumeKeepsUnfinishedEntities(t *testing.T) {
	dir := t.TempDir()
	cp := filepath.Join(dir, "scan.json")
	reg := sources.NewRegistry()
	reg.Register(&blockSource{})
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{Reg: reg, Committer: &fakeCommitter{}, CheckpointPath: cp}
	done := make(chan struct{})
	go func() {
		_, _ = e.Run(ctx, seedHost())
		close(done)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !e.Reg.For(graph.TypeHost)[0].(*blockSource).started.Load() {
		if time.Now().After(deadline) {
			t.Fatal("source did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	saved, err := loadCheckpoint(cp)
	if err != nil || saved == nil {
		t.Fatalf("checkpoint = %+v err=%v", saved, err)
	}
	if len(saved.Pending) != 1 || saved.Pending[0].Key != "a.example.com" {
		t.Fatalf("pending = %+v, want the interrupted host", saved.Pending)
	}

	// A fresh engine resumes the saved host and a completed run clears the file.
	reg2 := chain()
	e2 := &Engine{Reg: reg2, Committer: &fakeCommitter{}, CheckpointPath: cp, Resume: true}
	st, err := e2.Run(context.Background(), seedHost())
	if err != nil {
		t.Fatal(err)
	}
	if st.Produced != 2 {
		t.Errorf("resumed produced = %d, want the host's chain", st.Produced)
	}
	if _, err := loadCheckpoint(cp); err != nil {
		t.Fatal(err)
	}
	if _, err := filepath.Glob(cp); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointClearedOnSuccess(t *testing.T) {
	cp := filepath.Join(t.TempDir(), "scan.json")
	e := &Engine{Reg: chain(), Committer: &fakeCommitter{}, CheckpointPath: cp}
	if _, err := e.Run(context.Background(), seedHost()); err != nil {
		t.Fatal(err)
	}
	entries, _ := filepath.Glob(cp)
	if len(entries) != 0 {
		t.Errorf("checkpoint %s should be removed after successful run", cp)
	}
}

func TestEntityHostExtraction(t *testing.T) {
	cases := map[string]string{
		"https://App.Example.com/path": "app.example.com",
		"192.0.2.1:8080":               "192.0.2.1",
		"Example.COM.":                 "example.com",
	}
	for in, want := range cases {
		typ := graph.TypeHost
		switch {
		case strings.Contains(in, "://"):
			typ = graph.TypeURL
		case strings.Contains(in, ":"):
			typ = graph.TypeService
		case strings.HasSuffix(in, ".") || strings.Contains(in, "."):
			typ = graph.TypeDomain
		}
		if got := entityHost(typ, in); got != want {
			t.Errorf("entityHost(%s,%q)=%q want %q", typ, in, got, want)
		}
	}
}
