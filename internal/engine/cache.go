package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

// CacheStore is implemented by a committer that can persist passive source
// results between runs. The engine probes for this optional interface, so
// committers without a database (tests, dry runs) simply never cache.
type CacheStore interface {
	// GetCached returns the cached payload for (source, inputKey) when it has not
	// expired, with hit false when there is no usable entry.
	GetCached(ctx context.Context, source, inputKey string) (payload []byte, hit bool, err error)
	// PutCached stores payload for (source, inputKey) with the given lifetime.
	PutCached(ctx context.Context, source, inputKey string, ttl time.Duration, payload []byte) error
}

// cacheKey names one source result by entity type and canonical input key.
func cacheKey(t graph.EntityType, key string) string {
	return fmt.Sprintf("%s:%s", t, key)
}

// cachePayload is the serialized form of one source's buffer. Refs are the
// buffer's 1-based local handles, so replaying preserves entity/fact/edge links
// exactly.
type cachePayload struct {
	Entities []cacheEntity `json:"entities"`
	Facts    []cacheFact   `json:"facts"`
	Edges    []cacheEdge   `json:"edges"`
}

type cacheEntity struct {
	Type    graph.EntityType `json:"type"`
	Key     string           `json:"key"`
	Display string           `json:"display"`
}

type cacheFact struct {
	On         graph.Ref `json:"on"`
	Key        string    `json:"key"`
	Value      string    `json:"value"`
	Confidence float64   `json:"confidence"`
}

type cacheEdge struct {
	From       graph.Ref      `json:"from"`
	To         graph.Ref      `json:"to"`
	Rel        graph.EdgeType `json:"rel"`
	Confidence float64        `json:"confidence"`
}

// encodeBuffer serializes a buffer's emissions for the source cache.
func encodeBuffer(b *Buffer) ([]byte, error) {
	p := cachePayload{
		Entities: make([]cacheEntity, 0, len(b.entities)),
		Facts:    make([]cacheFact, 0, len(b.facts)),
		Edges:    make([]cacheEdge, 0, len(b.edges)),
	}
	for _, e := range b.entities {
		p.Entities = append(p.Entities, cacheEntity{Type: e.t, Key: e.key, Display: e.display})
	}
	for _, f := range b.facts {
		p.Facts = append(p.Facts, cacheFact{On: f.on, Key: f.key, Value: f.value, Confidence: f.confidence})
	}
	for _, e := range b.edges {
		p.Edges = append(p.Edges, cacheEdge{From: e.from, To: e.to, Rel: e.rel, Confidence: e.confidence})
	}
	return json.Marshal(p)
}

// decodeBuffer rebuilds a buffer from a cached payload.
func decodeBuffer(data []byte) (*Buffer, error) {
	var p cachePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	b := NewBuffer()
	for _, e := range p.Entities {
		ref := graph.Ref(len(b.entities) + 1)
		b.entities = append(b.entities, bufEntity{t: e.Type, key: e.Key, display: e.Display})
		b.index[string(e.Type)+"\x00"+e.Key] = ref
	}
	for _, f := range p.Facts {
		b.facts = append(b.facts, bufFact{on: f.On, key: f.Key, value: f.Value, confidence: f.Confidence})
	}
	for _, e := range p.Edges {
		b.edges = append(b.edges, bufEdge{from: e.From, to: e.To, rel: e.Rel, confidence: e.Confidence})
	}
	return b, nil
}
