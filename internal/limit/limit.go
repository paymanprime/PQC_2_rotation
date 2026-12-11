// Package limit is a keyed token-bucket rate limiter with bounded memory.
package limit

import (
	"math"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter allows Burst requests at once per key, refilled at Rate per second.
type Limiter struct {
	Rate    float64
	Burst   float64
	MaxKeys int // when exceeded, idle (full) buckets are dropped
	Now     func() time.Time

	mu sync.Mutex
	m  map[string]*bucket
}

func New(perMinute, burst float64, maxKeys int) *Limiter {
	return &Limiter{Rate: perMinute / 60, Burst: burst, MaxKeys: maxKeys, Now: time.Now, m: map[string]*bucket{}}
}

// Allow takes one token for key. If none is available it returns false and
// how long until one will be.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.MaxKeys {
			l.evict(now)
		}
		b = &bucket{tokens: l.Burst, last: now}
		l.m[key] = b
	}
	b.tokens = math.Min(l.Burst, b.tokens+now.Sub(b.last).Seconds()*l.Rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.Rate * float64(time.Second))
	return false, wait
}

// evict drops buckets that have refilled completely; if none have, it drops
// everything, which errs towards allowing traffic rather than unbounded memory.
func (l *Limiter) evict(now time.Time) {
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.Rate >= l.Burst {
			delete(l.m, k)
		}
	}
	if len(l.m) >= l.MaxKeys {
		l.m = map[string]*bucket{}
	}
}
