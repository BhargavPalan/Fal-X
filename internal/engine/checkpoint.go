package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/BhargavPalan/Fal-X/internal/graph"
)

// CheckpointJob is one entity still waiting to be fully worked.
type CheckpointJob struct {
	Type  graph.EntityType `json:"type"`
	Key   string           `json:"key"`
	Depth int              `json:"depth"`
}

// scanCheckpoint is the resumable state of a run: every entity already
// discovered and every entity whose work had not finished when it stopped.
type scanCheckpoint struct {
	Visited map[string]bool `json:"visited"`
	Pending []CheckpointJob `json:"pending"`
	Stats   Stats           `json:"stats"`
}

func loadCheckpoint(path string) (*scanCheckpoint, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator supplied checkpoint path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var cp scanCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	if cp.Visited == nil {
		cp.Visited = map[string]bool{}
	}
	if cp.Stats.SourceRuns == nil {
		cp.Stats.SourceRuns = map[string]int{}
	}
	return &cp, nil
}

func writeCheckpoint(path string, cp scanCheckpoint) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStats(s Stats) Stats {
	out := s
	out.SourceRuns = cloneIntMap(s.SourceRuns)
	return out
}
