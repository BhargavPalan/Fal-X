package sources

import (
	"context"
	"testing"
	"time"
)

func TestThrottleBacksOffOn429AndRecovers(t *testing.T) {
	th := NewThrottle()
	if th.Delay() != 0 {
		t.Fatalf("fresh throttle delay = %v", th.Delay())
	}
	th.Observe(429, 10*time.Millisecond)
	if d := th.Delay(); d < throttleMin || d > throttleMax {
		t.Fatalf("delay after 429 = %v", d)
	}
	th.Observe(503, 10*time.Millisecond)
	d := th.Delay()
	if d < throttleMin*2 {
		t.Fatalf("delay should double after repeat pressure, got %v", d)
	}
	if err := th.Wait(context.Background()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	for range throttleRecover {
		th.Observe(200, 50*time.Millisecond)
	}
	if th.Delay() >= d {
		t.Fatalf("delay did not decay after clean streak: %v -> %v", d, th.Delay())
	}
}

func TestThrottleSlowResponsesAddDelay(t *testing.T) {
	th := NewThrottle()
	th.Observe(200, throttleSlowRTT+time.Second)
	if th.Delay() < throttleSlowStep {
		t.Fatalf("slow response should add delay, got %v", th.Delay())
	}
	for range 10 {
		th.Observe(200, throttleSlowRTT+time.Second)
	}
	if th.Delay() > throttleSlowMax {
		t.Fatalf("slow delay exceeded cap: %v", th.Delay())
	}
}
