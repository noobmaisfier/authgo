package authgo

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func expireTokens(t *testing.T, e *testEnv, userID UserID) {
	t.Helper()
	e.pool.Exec(t.Context(), `UPDATE auth_accounts SET access_token_expires_at = now() - interval '1 hour' WHERE user_id = $1`, userID.Int64())
}

type tokenResult struct {
	tok OAuthToken
	err error
}

// hammer lance n appels simultanés (un top départ commun) et renvoie leurs résultats.
func hammer(n int, call func() (OAuthToken, error)) []tokenResult {
	out := make([]tokenResult, n)
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer done.Done()
			ready.Done()
			<-start
			out[i].tok, out[i].err = call()
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
	return out
}

func TestConcurrentRefreshRefreshesOnce(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	expireTokens(t, e, userID)
	idp.mu.Lock()
	idp.refreshDelay = 150 * time.Millisecond // le refresh prend du temps : tous les appelants se chevauchent
	idp.mu.Unlock()

	results := hammer(12, func() (OAuthToken, error) { return e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp") })

	for i, r := range results {
		if r.err != nil || r.tok.AccessToken != "at-refreshed-1" {
			t.Fatalf("appelant %d : %+v %v — tous doivent recevoir le token rafraîchi", i, r.tok, r.err)
		}
	}
	if idp.refreshCalls != 1 {
		t.Fatalf("%d rafraîchissements chez le fournisseur, 1 attendu (le refresh token tourne : 2 appels = un perdant)", idp.refreshCalls)
	}
	var locked int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE refresh_lock_until IS NOT NULL`).Scan(&locked)
	if locked != 0 {
		t.Fatal("le bail doit être libéré")
	}
}

func TestConcurrentRefreshAcrossServerInstances(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	// 2e instance du serveur sur la même base (comme un 2e pod / process)
	second, err := New(Config{
		DB: e.pool, BaseURL: e.srv.URL, RateLimit: RateLimitConfig{Disabled: true},
		OAuth: OAuthConfig{Providers: []OAuthProvider{idp.provider()}, StoreTokens: true, TokenEncryptionKey: tokenKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	expireTokens(t, e, userID)
	idp.mu.Lock()
	idp.refreshDelay = 150 * time.Millisecond
	idp.mu.Unlock()

	var n int
	var mu sync.Mutex
	results := hammer(12, func() (OAuthToken, error) {
		mu.Lock()
		n++
		useSecond := n%2 == 0
		mu.Unlock()
		if useSecond {
			return second.OAuthAccessToken(t.Context(), userID, "fakeidp")
		}
		return e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	})
	for i, r := range results {
		if r.err != nil || r.tok.AccessToken != "at-refreshed-1" {
			t.Fatalf("appelant %d : %+v %v", i, r.tok, r.err)
		}
	}
	if idp.refreshCalls != 1 {
		t.Fatalf("%d rafraîchissements entre 2 instances, 1 attendu", idp.refreshCalls)
	}
}

func TestRefreshLeaseOfCrashedInstanceExpires(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	expireTokens(t, e, userID)
	// une instance a pris le bail puis est morte : le bail court encore 1 s
	e.pool.Exec(t.Context(), `UPDATE auth_accounts SET refresh_lock_until = now() + interval '1 second' WHERE user_id = $1`, userID.Int64())

	start := time.Now()
	tok, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	elapsed := time.Since(start)
	if err != nil || tok.AccessToken != "at-refreshed-1" {
		t.Fatalf("le bail expiré doit pouvoir être repris : %+v %v", tok, err)
	}
	if elapsed < 700*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("attente de %v : le bail de 1 s devait être attendu, pas plus", elapsed)
	}
	if idp.refreshCalls != 1 {
		t.Fatalf("refreshCalls = %d", idp.refreshCalls)
	}
}

func TestFailedRefreshReleasesLease(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	expireTokens(t, e, userID)
	idp.mu.Lock()
	idp.refresh = "revoque" // le fournisseur refusera le refresh token
	idp.mu.Unlock()

	var ae *Error
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); !errors.As(err, &ae) || ae.Code != "OAUTH_TOKEN_UNAVAILABLE" {
		t.Fatalf("OAUTH_TOKEN_UNAVAILABLE attendu : %v", err)
	}
	var locked int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE refresh_lock_until IS NOT NULL`).Scan(&locked)
	if locked != 0 {
		t.Fatal("un échec doit libérer le bail (sinon les appelants suivants attendraient 30 s)")
	}
	// et l'appelant suivant échoue immédiatement, sans attendre
	start := time.Now()
	e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if time.Since(start) > 2*time.Second {
		t.Fatal("l'échec suivant ne doit pas attendre un bail fantôme")
	}
}

func TestRefreshCompletesEvenIfCallerContextIsCancelled(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	expireTokens(t, e, userID)
	idp.mu.Lock()
	idp.refreshDelay = 300 * time.Millisecond
	idp.mu.Unlock()

	// l'appelant abandonne après 50 ms, alors que le fournisseur a déjà tourné le refresh token
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	tok, err := e.auth.OAuthAccessToken(ctx, userID, "fakeidp")
	if err != nil || tok.AccessToken != "at-refreshed-1" {
		t.Fatalf("le rafraîchissement lancé doit aller au bout : %+v %v", tok, err)
	}
	// le nouveau refresh token (rt-2) n'est pas perdu : l'état en base est cohérent avec celui du fournisseur
	idp.mu.Lock()
	idp.refreshDelay = 0
	idp.mu.Unlock()
	expireTokens(t, e, userID)
	tok, err = e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if err != nil || tok.AccessToken != "at-refreshed-2" {
		t.Fatalf("le refresh token rotatif doit avoir été enregistré : %+v %v", tok, err)
	}
}

func TestWaitingCallerHonorsItsContext(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	expireTokens(t, e, userID)
	e.pool.Exec(t.Context(), `UPDATE auth_accounts SET refresh_lock_until = now() + interval '1 minute' WHERE user_id = $1`, userID.Int64())

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.auth.OAuthAccessToken(ctx, userID, "fakeidp")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("l'attente doit respecter le contexte : %v après %v", err, time.Since(start))
	}
	if idp.refreshCalls != 0 {
		t.Fatal("aucun rafraîchissement tant que le bail d'un autre est valide")
	}
}
