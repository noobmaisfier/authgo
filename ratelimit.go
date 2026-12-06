package authgo

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const maxRateLimitEntries = 100_000

// memRateLimitStore : limiteur à fenêtre fixe en mémoire, borné à maxRateLimitEntries clés.
type memRateLimitStore struct {
	mu     sync.Mutex
	hits   map[string]*window
	lastGC time.Time
}

type window struct {
	start  time.Time
	window time.Duration
	count  int
}

func newMemRateLimitStore() *memRateLimitStore {
	return &memRateLimitStore{hits: map[string]*window{}}
}

func (s *memRateLimitStore) gc(now time.Time) {
	for k, w := range s.hits {
		if now.Sub(w.start) > w.window {
			delete(s.hits, k)
		}
	}
	s.lastGC = now
}

func (s *memRateLimitStore) Allow(_ context.Context, key string, max int, win time.Duration) (bool, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if now.Sub(s.lastGC) > 2*win {
		s.gc(now)
	}
	w, ok := s.hits[key]
	if !ok || now.Sub(w.start) > win {
		if !ok && len(s.hits) >= maxRateLimitEntries {
			s.gc(now)
			for k := range s.hits {
				if len(s.hits) < maxRateLimitEntries {
					break
				}
				delete(s.hits, k)
			}
		}
		s.hits[key] = &window{start: now, window: win, count: 1}
		return true, nil
	}
	w.count++
	return w.count <= max, nil
}

func (s *memRateLimitStore) Blocked(_ context.Context, key string, max int, win time.Duration) (bool, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	w, ok := s.hits[key]
	if !ok || now.Sub(w.start) > win {
		return false, nil
	}
	return w.count >= max, nil
}

func (s *memRateLimitStore) Reset(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.hits, key)
	s.mu.Unlock()
	return nil
}

func (a *Auth) allowRateLimit(ctx context.Context, key string, max int, win time.Duration) bool {
	if a.cfg.RateLimit.Disabled {
		return true
	}
	ok, err := a.rlStore.Allow(ctx, key, max, win)
	if err != nil {
		a.log.Warn("authgo: rate limit store", "err", err)
		return true
	}
	return ok
}

func (a *Auth) accountAllowed(ctx context.Context, key string) bool {
	if a.cfg.RateLimit.Disabled {
		return true
	}
	blocked, err := a.rlStore.Blocked(ctx, key, a.cfg.RateLimit.AccountMax, a.cfg.RateLimit.AccountWindow)
	if err != nil {
		a.log.Warn("authgo: rate limit store", "err", err)
		return true
	}
	return !blocked
}

func (a *Auth) accountFail(ctx context.Context, key string) {
	if a.cfg.RateLimit.Disabled {
		return
	}
	if _, err := a.rlStore.Allow(ctx, key, a.cfg.RateLimit.AccountMax, a.cfg.RateLimit.AccountWindow); err != nil {
		a.log.Warn("authgo: rate limit store", "err", err)
	}
}

func (a *Auth) accountReset(ctx context.Context, key string) {
	if a.cfg.RateLimit.Disabled {
		return
	}
	if err := a.rlStore.Reset(ctx, key); err != nil {
		a.log.Warn("authgo: rate limit store", "err", err)
	}
}

func (a *Auth) limited(fn handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !a.allowRateLimit(r.Context(), a.clientIP(r)+"|"+r.URL.Path, a.cfg.RateLimit.Max, a.cfg.RateLimit.Window) {
			w.Header().Set("Retry-After", strconv.Itoa(int(a.cfg.RateLimit.Window.Seconds())))
			return ErrTooManyRequests
		}
		return fn(w, r)
	}
}
