package api

import (
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
)

// ipRateLimiter enforces a bounded sliding-window rate limit per client IP.
type ipRateLimiter struct {
	mu             sync.Mutex
	maxHits        int
	window         time.Duration
	trustedProxies []*net.IPNet
	entries        map[string][]time.Time
}

func newIPRateLimiter(maxHits int, window time.Duration, trustedProxies ...*net.IPNet) *ipRateLimiter {
	return &ipRateLimiter{
		maxHits:        maxHits,
		window:         window,
		trustedProxies: trustedProxies,
		entries:        make(map[string][]time.Time),
	}
}

func (l *ipRateLimiter) Allow(ip string) (bool, time.Duration) {
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	// Prevent unbounded memory growth under distributed scans
	if len(l.entries) > 10000 {
		for k, times := range l.entries {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(l.entries, k)
			}
		}
	}

	hits := l.entries[ip]
	pruned := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			pruned = append(pruned, t)
		}
	}

	if len(pruned) >= l.maxHits {
		l.entries[ip] = pruned
		retryAfter := pruned[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}

	l.entries[ip] = append(pruned, now)
	return true, 0
}

func (l *ipRateLimiter) Middleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := auth.ClientIPFromRequest(r, l.trustedProxies)
		allowed, retryAfter := l.Allow(ip)
		if !allowed {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
			writeErr(w, http.StatusTooManyRequests, "too many authentication attempts; please try again later")
			return
		}
		next(w, r)
	}
}
