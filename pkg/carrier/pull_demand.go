package carrier

import (
	"context"
	"sync/atomic"
	"time"
)

// pullDemand shares the authenticated peer's backlog hint across HTTP workers.
// Only the primary polls a quiet stream; secondary pulls use the short server wait.
type pullDemand struct {
	until atomic.Int64
}

func (d *pullDemand) observe(hasMore bool) {
	if hasMore {
		d.until.Store(time.Now().Add(450 * time.Millisecond).UnixNano())
	}
}

func (d *pullDemand) active() bool {
	return time.Now().UnixNano() < d.until.Load()
}

func (d *pullDemand) wait(worker int, backoff time.Duration) time.Duration {
	if d.active() {
		return 0
	}
	if worker > 0 {
		return 45 * time.Millisecond
	}
	if backoff == 0 {
		return 12 * time.Millisecond
	}
	return jitterDuration(backoff)
}

func (d *pullDemand) pause(ctx context.Context) {
	timer := time.NewTimer(40 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

func nextPullBackoff(backoff time.Duration, active bool) time.Duration {
	if active {
		return 0
	}
	return max(100*time.Millisecond, min(backoff*2, 750*time.Millisecond))
}
