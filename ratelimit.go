package authgo

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limiteur à fenêtre fixe, en mémoire, par processus. Suffisant pour une instance ;
// avec plusieurs instances, ajoute une limite au niveau du proxy / CDN.
type limiter struct {
	mu       sync.Mutex
	hits     map[string]*window
	max      int
	window   time.Duration
	disabled bool
	lastGC   time.Time
}

type window struct {
	start time.Time
	count int
}

func newLimiter(cfg RateLimitConfig) *limiter {
	return &limiter{hits: map[string]*window{}, max: cfg.Max, window: cfg.Window, disabled: cfg.Disabled}
}

func newAccountLimiter(cfg RateLimitConfig) *limiter {
	return &limiter{hits: map[string]*window{}, max: cfg.AccountMax, window: cfg.AccountWindow, disabled: cfg.Disabled}
}

func (l *limiter) gc(now time.Time) {
	if now.Sub(l.lastGC) > 2*l.window {
		for k, w := range l.hits {
			if now.Sub(w.start) > l.window {
				delete(l.hits, k)
			}
		}
		l.lastGC = now
	}
}

func (l *limiter) allow(key string) bool {
	if l.disabled {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.gc(now)
	w, ok := l.hits[key]
	if !ok || now.Sub(w.start) > l.window {
		l.hits[key] = &window{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= l.max
}

func (l *limiter) check(key string) bool {
	if l.disabled {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	w, ok := l.hits[key]
	if !ok || now.Sub(w.start) > l.window {
		return true
	}
	return w.count < l.max
}

func (l *limiter) fail(key string) {
	if l.disabled {
		return
	}
	l.allow(key)
}

func (l *limiter) reset(key string) {
	if l.disabled {
		return
	}
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}

func (a *Auth) limited(fn handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !a.limiter.allow(a.clientIP(r) + "|" + r.URL.Path) {
			w.Header().Set("Retry-After", strconv.Itoa(int(a.cfg.RateLimit.Window.Seconds())))
			return ErrTooManyRequests
		}
		return fn(w, r)
	}
}
