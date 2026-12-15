package factory

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

type rpsLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*tokenBucket
}

func newRPSLimiter(rps int) *rpsLimiter {
	if rps <= 0 {
		rps = 100
	}
	burst := float64(rps)
	if burst < 20 {
		burst = 20
	}
	l := &rpsLimiter{
		rate:    float64(rps),
		burst:   burst,
		buckets: make(map[string]*tokenBucket),
	}
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			cutoff := time.Now().Add(-5 * time.Minute)
			l.mu.Lock()
			for ip, b := range l.buckets {
				if b.lastSeen.Before(cutoff) {
					delete(l.buckets, ip)
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *rpsLimiter) Allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &tokenBucket{tokens: l.burst - 1, lastSeen: now}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rpsLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(extractClientIP(r)) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"success": false,
				"error": map[string]string{
					"code":    "RATE_LIMITED",
					"message": "too many requests; please slow down",
				},
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

type windowLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newWindowLimiter(limit int, window time.Duration) *windowLimiter {
	if limit <= 0 {
		limit = 10
	}
	l := &windowLimiter{
		limit:  limit,
		window: window,
		hits:   make(map[string][]time.Time),
	}
	go func() {
		ticker := time.NewTicker(window)
		defer ticker.Stop()
		for range ticker.C {
			cutoff := time.Now().Add(-window)
			l.mu.Lock()
			for ip, list := range l.hits {
				kept := list[:0]
				for _, ts := range list {
					if ts.After(cutoff) {
						kept = append(kept, ts)
					}
				}
				if len(kept) == 0 {
					delete(l.hits, ip)
				} else {
					l.hits[ip] = kept
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *windowLimiter) Allow(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	prev := l.hits[ip]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.limit {
		l.hits[ip] = kept
		return false
	}
	l.hits[ip] = append(kept, now)
	return true
}

func authStrictRateLimitMiddleware(limiter *windowLimiter) func(http.Handler) http.Handler {
	retryAfter := strconv.Itoa(int(limiter.window.Seconds()))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && isStrictAuthPath(r.URL.Path) {
				if !limiter.Allow(extractClientIP(r)) {
					w.Header().Set("Retry-After", retryAfter)
					writeJSON(w, http.StatusTooManyRequests, map[string]any{
						"success": false,
						"error": map[string]string{
							"code":    "RATE_LIMITED",
							"message": "too many authentication attempts; try again shortly",
						},
					})
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isStrictAuthPath(path string) bool {
	switch path {
	case "/api/v1/auth/login",
		"/api/v1/auth/select-company",
		"/api/v1/auth/refresh",
		"/api/v1/auth/password/change":
		return true
	}
	return strings.HasPrefix(path, "/api/v1/auth/otp/") ||
		strings.HasPrefix(path, "/api/v1/auth/mpin/")
}

func extractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
