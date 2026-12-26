package sources

import (
	"context"
	"sync"
	"time"
)

// Throttle adapts request pacing to the target's behaviour. A rate-limit or
// temporary-unavailable response doubles the delay between requests up to a cap;
// consistently slow responses add a smaller delay; a run of clean responses
// decays the delay back toward zero. It is safe for concurrent use.
type Throttle struct {
	mu           sync.Mutex
	delay        time.Duration
	streak       int
	lastIncrease time.Time
}

// NewThrottle returns an unthrottled limiter. It starts slowing only after the
// target signals pressure (429/503/408) or sustained slow responses.
func NewThrottle() *Throttle { return &Throttle{} }

const (
	throttleMin      = 150 * time.Millisecond
	throttleMax      = 5 * time.Second
	throttleSlowStep = 100 * time.Millisecond
	throttleSlowMax  = 2 * time.Second
	throttleSlowRTT  = 3 * time.Second
	throttleRecover  = 25
)

// Wait blocks until the current delay has elapsed or ctx is cancelled.
func (t *Throttle) Wait(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	d := t.delay
	t.mu.Unlock()
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Observe records a response status and round-trip time and adjusts the delay.
func (t *Throttle) Observe(status int, rtt time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch status {
	case 429, 503, 408:
		next := t.delay * 2
		if next < throttleMin {
			next = throttleMin
		}
		if next > throttleMax {
			next = throttleMax
		}
		t.delay = next
		t.streak = 0
		t.lastIncrease = time.Now()
		return
	}
	if status > 0 && rtt >= throttleSlowRTT && t.delay < throttleSlowMax {
		t.delay += throttleSlowStep
		if t.delay > throttleSlowMax {
			t.delay = throttleSlowMax
		}
		t.streak = 0
		return
	}
	if status > 0 && status < 400 {
		t.streak++
		if t.streak >= throttleRecover && t.delay > 0 {
			t.delay = t.delay * 3 / 4
			if t.delay < 25*time.Millisecond {
				t.delay = 0
			}
			t.streak = 0
		}
	}
}

// Delay reports the current pacing delay (for tests and diagnostics).
func (t *Throttle) Delay() time.Duration {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.delay
}
