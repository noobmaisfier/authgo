package authgo

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Les tests d'intégration exigent un PostgreSQL : TEST_DATABASE_URL=postgres://... go test ./...
// ATTENTION : le schéma public de cette base est supprimé puis recréé à chaque test.

type testEnv struct {
	t       *testing.T
	auth    *Auth
	srv     *httptest.Server
	pool    *pgxpool.Pool
	c       *tclient
	resetCh chan EmailPayload
	verifCh chan EmailPayload
}

type tclient struct {
	e *testEnv
	h *http.Client
}

func newEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL non défini")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	// Migrate doit être idempotent.
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate (2e fois): %v", err)
	}

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)

	e := &testEnv{t: t, srv: srv, pool: pool, resetCh: make(chan EmailPayload, 10), verifCh: make(chan EmailPayload, 10)}
	cfg := Config{
		DB:        pool,
		IDKey:     []byte("authgo-test-id-key-32-bytes-min!"),
		BaseURL:   srv.URL,
		RateLimit: RateLimitConfig{Disabled: true},
		EmailAndPassword: EmailAndPasswordConfig{
			SendResetPassword:     func(_ context.Context, m EmailPayload) error { e.resetCh <- m; return nil },
			SendVerificationEmail: func(_ context.Context, m EmailPayload) error { e.verifCh <- m; return nil },
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.auth = a
	mux := http.NewServeMux()
	a.Mount(mux)
	handler = mux
	e.c = e.newClient()
	return e
}

func (e *testEnv) newClient() *tclient {
	jar, _ := cookiejar.New(nil)
	return &tclient{e: e, h: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do envoie une requête JSON (Origin = origine de confiance, comme un navigateur sur le front).
func (c *tclient) do(method, path string, body any, hdr ...string) (int, []byte, http.Header) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+"/api/auth"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", c.e.srv.URL)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	res, err := c.h.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out, res.Header
}

// call : do + décodage JSON dans out (si non nil).
func (c *tclient) call(method, path string, body, out any, hdr ...string) int {
	c.e.t.Helper()
	st, raw, _ := c.do(method, path, body, hdr...)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.e.t.Fatalf("%s %s : JSON illisible %q : %v", method, path, raw, err)
		}
	}
	return st
}

func (c *tclient) wantStatus(want int, method, path string, body any) []byte {
	c.e.t.Helper()
	st, raw, _ := c.do(method, path, body)
	if st != want {
		c.e.t.Fatalf("%s %s : statut %d, attendu %d (%s)", method, path, st, want, raw)
	}
	return raw
}

// wantCode : attend une erreur standardisée avec ce code.
func (c *tclient) wantCode(code, method, path string, body any, hdr ...string) {
	c.e.t.Helper()
	var er struct {
		Code string `json:"code"`
	}
	st := c.call(method, path, body, &er, hdr...)
	if st < 400 || er.Code != code {
		c.e.t.Fatalf("%s %s : statut %d code %q, attendu le code %q", method, path, st, er.Code, code)
	}
}

func (e *testEnv) signUp(c *tclient, email, password string) User {
	e.t.Helper()
	var res authResponse
	if st := c.call("POST", "/sign-up/email", map[string]string{"name": "Test", "email": email, "password": password}, &res); st != 200 {
		e.t.Fatalf("sign-up : statut %d", st)
	}
	return res.User
}

func (e *testEnv) session(c *tclient) *SessionData {
	e.t.Helper()
	var sd *SessionData
	if st := c.call("GET", "/get-session", nil, &sd); st != 200 {
		e.t.Fatalf("get-session : statut %d", st)
	}
	return sd
}

func recv[T any](t *testing.T, ch chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("aucun email reçu")
		panic("unreachable")
	}
}

// newEnvSameDB crée une seconde instance (autre config) sur la base de l'instance existante.
func newEnvSameDB(t *testing.T, base *testEnv, mutate func(*Config)) *testEnv {
	t.Helper()
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	e := &testEnv{t: t, srv: srv, pool: base.pool, resetCh: make(chan EmailPayload, 10), verifCh: make(chan EmailPayload, 10)}
	cfg := Config{DB: base.pool, BaseURL: srv.URL, RateLimit: RateLimitConfig{Disabled: true}}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.auth = a
	mux := http.NewServeMux()
	a.Mount(mux)
	handler = mux
	e.c = e.newClient()
	return e
}
