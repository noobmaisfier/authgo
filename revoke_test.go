package authgo

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/noobmaisfier/authgo/db"
	"github.com/noobmaisfier/qlx/qt"
)

func (f *fakeIdP) revokeHandler(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeCalls++
	f.lastRevoke = r.PostForm
	if r.Form.Get("client_id") != "web-client" || r.Form.Get("client_secret") != "web-secret" {
		w.WriteHeader(401)
		return
	}
	if f.revokeStatus != 0 {
		w.WriteHeader(f.revokeStatus)
		_, _ = w.Write([]byte(f.revokeError))
		return
	}
	w.WriteHeader(200)
}

// linkedUser : un utilisateur avec mot de passe qui lie le fournisseur (tokens stockés si StoreTokens).
func linkedUser(t *testing.T, e *testEnv, idp *fakeIdP) (c *tclient, userID UserID, accountID AccountID) {
	t.Helper()
	c = e.newClient()
	user := e.signUp(c, "me@example.com", pw)
	var res oauthStartResponse
	c.call("POST", "/link-oauth", map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/settings", "password": pw}, &res)
	u, _ := url.Parse(res.URL)
	idp.mu.Lock()
	idp.wantChallenge = u.Query().Get("code_challenge")
	idp.mu.Unlock()
	if st, _, hdr := c.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil); st != 302 {
		t.Fatalf("liaison : %d %s", st, hdr.Get("Location"))
	}
	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	for _, a := range accounts {
		if a.ProviderID == "fakeidp" {
			accountID = a.ID
		}
	}
	if accountID.IsZero() {
		t.Fatal("compte fournisseur introuvable")
	}
	return c, user.ID, accountID
}

func TestUnlinkRevokesAtProvider(t *testing.T) {
	e, idp := tokenEnv(t, true)
	c, _, accountID := linkedUser(t, e, idp)

	var res unlinkAccountResponse
	if st := c.call("POST", "/unlink-account", map[string]string{"id": accountID.String(), "password": pw}, &res); st != 200 || !res.Status || !res.Revoked {
		t.Fatalf("unlink : %d %+v", st, res)
	}
	if idp.revokeCalls != 1 {
		t.Fatalf("1 appel de révocation attendu : %d", idp.revokeCalls)
	}
	f := idp.lastRevoke
	if f.Get("token") != "rt-1" || f.Get("token_type_hint") != "refresh_token" || f.Get("client_id") != "web-client" {
		t.Fatalf("la révocation doit viser le refresh token : %v", f)
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE provider_id = 'fakeidp'`).Scan(&n)
	if n != 0 {
		t.Fatal("le compte fournisseur doit être supprimé")
	}
}

func TestUnlinkRevokesAccessTokenWhenNoRefreshToken(t *testing.T) {
	e, idp := tokenEnv(t, true)
	idp.mu.Lock()
	idp.refresh = "" // le fournisseur ne renvoie pas de refresh token
	idp.mu.Unlock()
	c, _, accountID := linkedUser(t, e, idp)
	var res unlinkAccountResponse
	c.call("POST", "/unlink-account", map[string]string{"id": accountID.String(), "password": pw}, &res)
	if !res.Revoked || idp.lastRevoke.Get("token") != "at-123" || idp.lastRevoke.Get("token_type_hint") != "access_token" {
		t.Fatalf("révocation du token d'accès attendue : %+v %v", res, idp.lastRevoke)
	}
}

func TestUnlinkSucceedsEvenIfProviderRevocationFails(t *testing.T) {
	e, idp := tokenEnv(t, true)
	idp.mu.Lock()
	idp.revokeStatus = 500
	idp.mu.Unlock()
	c, _, accountID := linkedUser(t, e, idp)
	var res unlinkAccountResponse
	if st := c.call("POST", "/unlink-account", map[string]string{"id": accountID.String(), "password": pw}, &res); st != 200 || !res.Status || res.Revoked {
		t.Fatalf("le déliement doit réussir, revoked=false : %d %+v", st, res)
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE provider_id = 'fakeidp'`).Scan(&n)
	if n != 0 {
		t.Fatal("le compte doit être délié malgré l'échec de la révocation")
	}
}

func TestUnlinkTreatsInvalidTokenAsRevoked(t *testing.T) {
	e, idp := tokenEnv(t, true)
	idp.mu.Lock()
	idp.revokeStatus = 400
	idp.revokeError = `{"error":"invalid_token"}` // déjà révoqué ou expiré chez le fournisseur
	idp.mu.Unlock()
	c, _, accountID := linkedUser(t, e, idp)
	var res unlinkAccountResponse
	c.call("POST", "/unlink-account", map[string]string{"id": accountID.String(), "password": pw}, &res)
	if !res.Revoked {
		t.Fatalf("un token déjà invalide compte comme révoqué : %+v", res)
	}
}

func TestUnlinkWithoutStoredTokensDoesNotCallProvider(t *testing.T) {
	e, idp := tokenEnv(t, false) // StoreTokens désactivé
	c, _, accountID := linkedUser(t, e, idp)
	var res unlinkAccountResponse
	c.call("POST", "/unlink-account", map[string]string{"id": accountID.String(), "password": pw}, &res)
	if !res.Status || res.Revoked || idp.revokeCalls != 0 {
		t.Fatalf("aucun appel attendu sans tokens : %+v appels=%d", res, idp.revokeCalls)
	}
	// un compte « credential » n'a rien à révoquer non plus
	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	var cred Account
	for _, a := range accounts {
		if a.ProviderID == "credential" {
			cred = a
		}
	}
	// (il reste le seul compte : non délieable) mais la route répond proprement
	c.wantCode("ACCOUNT_NOT_UNLINKABLE", "POST", "/unlink-account", map[string]string{"id": cred.ID.String(), "password": pw})
}

func TestRevokeOAuthAccessKeepsAccountLinked(t *testing.T) {
	e, idp := tokenEnv(t, true)
	_, userID, _ := linkedUser(t, e, idp)

	// échec chez le fournisseur : erreur, tokens conservés pour réessayer
	idp.mu.Lock()
	idp.revokeStatus = 503
	idp.mu.Unlock()
	if revoked, err := e.auth.RevokeOAuthAccess(t.Context(), userID, "fakeidp"); err == nil || revoked {
		t.Fatalf("l'échec doit être remonté : %v %v", revoked, err)
	}
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err != nil {
		t.Fatalf("les tokens doivent être conservés après un échec : %v", err)
	}

	// succès : tokens effacés, compte toujours lié
	idp.mu.Lock()
	idp.revokeStatus = 0
	idp.mu.Unlock()
	if revoked, err := e.auth.RevokeOAuthAccess(t.Context(), userID, "fakeidp"); err != nil || !revoked {
		t.Fatalf("RevokeOAuthAccess : %v %v", revoked, err)
	}
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err == nil {
		t.Fatal("plus de token utilisable après révocation")
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND provider_id = 'fakeidp'`, userID).Scan(&n)
	if n != 1 {
		t.Fatal("le compte doit rester lié pour la connexion")
	}
	// rien à révoquer une 2e fois, et cas limites
	if revoked, err := e.auth.RevokeOAuthAccess(t.Context(), userID, "fakeidp"); err != nil || revoked {
		t.Fatalf("2e appel : %v %v", revoked, err)
	}
	if revoked, err := e.auth.RevokeOAuthAccess(t.Context(), qt.IDOf[db.AuthUsersIDSpace](999999), "fakeidp"); err != nil || revoked {
		t.Fatalf("utilisateur sans compte : %v %v", revoked, err)
	}
	if _, err := e.auth.RevokeOAuthAccess(t.Context(), userID, "nope"); err == nil {
		t.Fatal("fournisseur inconnu")
	}
}

func TestGitHubRevocation(t *testing.T) {
	type seen struct {
		method, path, user, pass, body string
	}
	var got seen
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u, p, _ := r.BasicAuth()
		got = seen{r.Method, r.URL.Path, u, p, string(b)}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	old := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = old }()

	gh := GitHub("cid", "csecret")
	if gh.RevokeFunc == nil {
		t.Fatal("GitHub doit avoir une révocation")
	}
	req := RevokeRequest{ClientID: "cid", ClientSecret: "csecret", AccessToken: "gho_abc"}
	if err := gh.revoke(context.Background(), http.DefaultClient, req); err != nil {
		t.Fatalf("204 : %v", err)
	}
	var body map[string]string
	_ = json.Unmarshal([]byte(got.body), &body)
	if got.method != "DELETE" || got.path != "/applications/cid/grant" || got.user != "cid" || got.pass != "csecret" || body["access_token"] != "gho_abc" {
		t.Fatalf("requête GitHub inattendue : %+v", got)
	}
	status = http.StatusNotFound // déjà révoqué
	if err := gh.revoke(context.Background(), http.DefaultClient, req); err != nil {
		t.Fatalf("404 doit compter comme révoqué : %v", err)
	}
	for _, st := range []int{http.StatusUnauthorized, http.StatusInternalServerError} {
		status = st
		if err := gh.revoke(context.Background(), http.DefaultClient, req); err == nil {
			t.Fatalf("statut %d : une erreur est attendue", st)
		}
	}
	if err := gh.revoke(context.Background(), http.DefaultClient, RevokeRequest{ClientID: "cid"}); err == nil {
		t.Fatal("sans token d'accès, GitHub ne peut pas révoquer")
	}
}

func TestProvidersHaveRevocation(t *testing.T) {
	if g := Google("id", "s"); g.RevokeURL != "https://oauth2.googleapis.com/revoke" {
		t.Fatalf("Google : %q", g.RevokeURL)
	}
	if a := AppleWeb("svc", "TEAM", "KEY", mustPEM(t)); a.RevokeURL != "https://appleid.apple.com/auth/revoke" {
		t.Fatalf("Apple : %q", a.RevokeURL)
	}
}

func mustPEM(t *testing.T) string {
	_, p := newAppleKey(t, ellipticP256())
	return p
}

func ellipticP256() elliptic.Curve { return elliptic.P256() }
