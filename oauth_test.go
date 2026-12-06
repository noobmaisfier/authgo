package authgo

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noobmaisfier/authgo/db"
	"github.com/noobmaisfier/qlx/qt"
)

// fakeIdP simule un fournisseur OpenID Connect (jwks, token, userinfo).
type fakeIdP struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	prof map[string]any // réponse de /userinfo
	// dernier code_challenge vu à /authorize (renseigné par le test) pour vérifier PKCE à /token
	wantChallenge string
	tokenCalls    int
	refresh       string // refresh token actuellement valide
	refreshCalls  int
	// Apple : clé publique qui doit avoir signé le secret client (JWT ES256)
	applePub          *ecdsa.PublicKey
	appleSecretErrors int
	// révocation (RFC 7009)
	revokeCalls  int
	refreshDelay time.Duration
	lastRevoke   url.Values
	revokeStatus int    // 0 = succès (200)
	revokeError  string // corps d'erreur renvoyé quand revokeStatus != 0
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, refresh: "rt-1", prof: map[string]any{"sub": "idp-user-1", "email": "new@example.com", "email_verified": true, "name": "Nouvel Utilisateur", "picture": "https://img.example/p.png"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		delay := f.refreshDelay
		f.mu.Unlock()
		if r.Form.Get("grant_type") == "refresh_token" && delay > 0 {
			time.Sleep(delay) // élargit la fenêtre de course entre rafraîchissements simultanés
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokenCalls++
		deny := func() {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		}
		if r.Form.Get("client_id") != "web-client" || r.Form.Get("client_secret") != "web-secret" {
			deny()
			return
		}
		switch r.Form.Get("grant_type") {
		case "refresh_token": // rotation : chaque refresh token n'est valable qu'une fois
			if r.Form.Get("refresh_token") != f.refresh {
				deny()
				return
			}
			f.refreshCalls++
			f.refresh = fmt.Sprintf("rt-%d", f.refreshCalls+1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("at-refreshed-%d", f.refreshCalls), "refresh_token": f.refresh, "expires_in": 3600, "token_type": "Bearer"})
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Form.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.wantChallenge {
				deny()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-123", "refresh_token": f.refresh, "expires_in": 3600, "scope": "openid email", "token_type": "Bearer"})
		default:
			deny()
		}
	})
	mux.HandleFunc("/apple-token", f.appleTokenHandler)
	mux.HandleFunc("/revoke", f.revokeHandler)
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-123" {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(f.prof)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) setProfile(p map[string]any) { f.mu.Lock(); f.prof = p; f.mu.Unlock() }

func (f *fakeIdP) provider() OAuthProvider {
	return OAuthProvider{
		ID: "fakeidp", ClientID: "web-client", ClientSecret: "web-secret",
		Scopes: []string{"openid", "email"}, AuthURL: f.srv.URL + "/authorize", TokenURL: f.srv.URL + "/token",
		FetchProfile: func(ctx context.Context, hc *http.Client, token string) (OAuthProfile, error) {
			var u struct {
				Sub           string   `json:"sub"`
				Email         string   `json:"email"`
				EmailVerified flexBool `json:"email_verified"`
				Name          string   `json:"name"`
				Picture       string   `json:"picture"`
			}
			if err := getJSON(ctx, hc, f.srv.URL+"/userinfo", token, &u); err != nil {
				return OAuthProfile{}, err
			}
			return OAuthProfile{ID: u.Sub, Email: u.Email, EmailVerified: bool(u.EmailVerified), Name: u.Name, Image: u.Picture}, nil
		},
		OfflineAuthParams: map[string]string{"access_type": "offline"},
		RevokeURL:         f.srv.URL + "/revoke",
		IDToken:           &IDTokenConfig{Issuers: []string{"https://idp.test"}, JWKSURL: f.srv.URL + "/jwks", Audiences: []string{"ios-client"}},
	}
}

func (f *fakeIdP) mint(mutate func(claims map[string]any, header map[string]any)) (string, error) {
	claims := map[string]any{"iss": "https://idp.test", "aud": "ios-client", "sub": "idp-user-1", "email": "new@example.com",
		"email_verified": true, "name": "Nouvel Utilisateur", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}
	if mutate != nil {
		mutate(claims, header)
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	signing := enc(header) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (f *fakeIdP) jwt(t *testing.T, mutate func(claims map[string]any, header map[string]any)) string {
	t.Helper()
	tok, err := f.mint(mutate)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func idpEnv(t *testing.T) (*testEnv, *fakeIdP) {
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
	})
	return e, idp
}

// ---------- ID token (mobile) ----------

func TestIDTokenSignIn(t *testing.T) {
	e, idp := idpEnv(t)
	c := e.newClient()
	bearer := []string{"X-Auth-Bearer", "1", "Origin", ""}

	var res authResponse
	st := c.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res, bearer...)
	if st != 200 || deref(res.User.Email) != "new@example.com" || !res.IsNewUser || res.Token == nil || !res.User.EmailVerified {
		t.Fatalf("première connexion : %d %+v", st, res)
	}
	// 2e connexion : même utilisateur, plus "nouveau"
	var res2 authResponse
	c.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res2, bearer...)
	if res2.User.ID != res.User.ID || res2.IsNewUser {
		t.Fatalf("2e connexion : %+v", res2)
	}
	// le token bearer fonctionne
	var sd *SessionData
	e.newClient().call("GET", "/get-session", nil, &sd, "Authorization", "Bearer "+*res.Token)
	if sd == nil || sd.User.ID != res.User.ID {
		t.Fatal("session bearer introuvable")
	}
}

func TestIDTokenRejections(t *testing.T) {
	e, idp := idpEnv(t)
	c := e.newClient()
	try := func(name, token, nonce string) {
		t.Helper()
		c.wantCode("INVALID_ID_TOKEN", "POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": token, "nonce": nonce}, "Origin", "")
		_ = name
	}
	try("audience", idp.jwt(t, func(cl, h map[string]any) { cl["aud"] = "autre-app" }), "")
	try("émetteur", idp.jwt(t, func(cl, h map[string]any) { cl["iss"] = "https://evil.example" }), "")
	try("expiré", idp.jwt(t, func(cl, h map[string]any) { cl["exp"] = time.Now().Add(-time.Hour).Unix() }), "")
	try("futur", idp.jwt(t, func(cl, h map[string]any) { cl["iat"] = time.Now().Add(time.Hour).Unix() }), "")
	try("alg none", idp.jwt(t, func(cl, h map[string]any) { h["alg"] = "none" }), "")
	try("alg HS256", idp.jwt(t, func(cl, h map[string]any) { h["alg"] = "HS256" }), "")
	try("kid inconnu", idp.jwt(t, func(cl, h map[string]any) { h["kid"] = "inconnu" }), "")
	try("sans sub", idp.jwt(t, func(cl, h map[string]any) { delete(cl, "sub") }), "")
	try("nonce faux", idp.jwt(t, func(cl, h map[string]any) { cl["nonce"] = "abc" }), "autre")
	try("vide", "", "")
	try("mal formé", "a.b", "")
	// signature falsifiée : on modifie le payload sans re-signer
	parts := strings.Split(idp.jwt(t, nil), ".")
	forged, _ := json.Marshal(map[string]any{"iss": "https://idp.test", "aud": "ios-client", "sub": "admin", "email": "admin@example.com", "email_verified": true, "exp": time.Now().Add(time.Hour).Unix()})
	try("signature falsifiée", parts[0]+"."+base64.RawURLEncoding.EncodeToString(forged)+"."+parts[2], "")

	// nonce correct (en clair, ou haché en SHA-256 hex comme Apple) : accepté
	if st := c.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "nonce": "n-1", "idToken": idp.jwt(t, func(cl, h map[string]any) { cl["nonce"] = "n-1" })}, nil, "X-Auth-Bearer", "1", "Origin", ""); st != 200 {
		t.Fatalf("nonce en clair refusé : %d", st)
	}
	sum := sha256.Sum256([]byte("n-2"))
	hexNonce := ""
	for _, b := range sum {
		hexNonce += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
	}
	if st := c.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "nonce": "n-2", "idToken": idp.jwt(t, func(cl, h map[string]any) { cl["nonce"] = hexNonce })}, nil, "X-Auth-Bearer", "1", "Origin", ""); st != 200 {
		t.Fatalf("nonce haché refusé : %d", st)
	}
	c.wantCode("OAUTH_PROVIDER_NOT_FOUND", "POST", "/sign-in/oauth/id-token", map[string]string{"provider": "inconnu", "idToken": "x"}, "Origin", "")
}

func TestIDTokenAccountLinkingRules(t *testing.T) {
	e, idp := idpEnv(t)
	idTok := func(mut func(cl, h map[string]any)) (int, authResponse) {
		var res authResponse
		st := e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, mut)}, &res, "Origin", "")
		return st, res
	}

	// 1. compte existant + email NON garanti par le fournisseur : pas de liaison
	victim := e.signUp(e.newClient(), "new@example.com", pw)
	var er struct{ Code string }
	e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, func(cl, h map[string]any) { cl["email_verified"] = false })}, &er, "Origin", "")
	if er.Code != "ACCOUNT_NOT_LINKED" {
		t.Fatalf("ACCOUNT_NOT_LINKED attendu, reçu %q", er.Code)
	}

	// 2. email garanti : liaison. Le compte n'avait jamais vérifié son email (squat possible)
	//    => mot de passe et sessions supprimés, email marqué vérifié.
	squatterSession := e.newClient()
	squatterSession.call("POST", "/sign-in/email", map[string]string{"email": "new@example.com", "password": pw}, nil)
	st, res := idTok(nil)
	if st != 200 || res.User.ID != victim.ID || res.IsNewUser || !res.User.EmailVerified {
		t.Fatalf("liaison : %d %+v", st, res)
	}
	if e.session(squatterSession) != nil {
		t.Fatal("les sessions du squatteur doivent être révoquées")
	}
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "new@example.com", "password": pw})

	// 3. un autre compte fournisseur (autre sub) avec le même email : lié aussi à cet utilisateur
	st, res = idTok(func(cl, h map[string]any) { cl["sub"] = "idp-user-2" })
	if st != 200 || res.User.ID != victim.ID {
		t.Fatalf("2e identité : %d %+v", st, res)
	}

	// 4. email vérifié existant : le mot de passe n'est PAS supprimé
	e.signUp(e.newClient(), "ok@example.com", pw)
	e.pool.Exec(t.Context(), `UPDATE auth_users SET email_verified = true WHERE email = 'ok@example.com'`)
	idTok(func(cl, h map[string]any) { cl["sub"] = "idp-user-3"; cl["email"] = "ok@example.com" })
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "ok@example.com", "password": pw})

	// 5. pas d'email du tout
	var er2 struct{ Code string }
	e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, func(cl, h map[string]any) { cl["sub"] = "idp-user-9"; delete(cl, "email") })}, &er2, "Origin", "")
	if er2.Code != "OAUTH_EMAIL_REQUIRED" {
		t.Fatalf("OAUTH_EMAIL_REQUIRED attendu, reçu %q", er2.Code)
	}
}

func TestIDTokenWithTwoFactor(t *testing.T) {
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) {
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
	})
	// compte créé via ID token, puis 2FA activée (compte sans mot de passe : aucun mot de passe exigé)
	c := e.newClient()
	var res authResponse
	c.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res, "X-Auth-Bearer", "1", "Origin", "")
	auth := []string{"Authorization", "Bearer " + *res.Token, "Origin", ""}
	var setup twoFactorSetupResponse
	if st := c.call("POST", "/two-factor/enable", map[string]string{}, &setup, auth...); st != 200 {
		t.Fatalf("enable sans mot de passe : %d", st)
	}
	c.call("POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)}, nil, auth...)

	// nouvelle connexion par ID token : challenge 2FA, pas de session
	var raw map[string]any
	e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &raw, "X-Auth-Bearer", "1", "Origin", "")
	if raw["twoFactorRequired"] != true || raw["twoFactorToken"] == nil || raw["user"] != nil {
		t.Fatalf("2FA attendue : %v", raw)
	}
	// mode bearer : le jeton du challenge passe dans le corps
	fresh := e.newClient()
	var ok authResponse
	st := fresh.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0), "twoFactorToken": raw["twoFactorToken"]}, &ok, "X-Auth-Bearer", "1", "Origin", "")
	if st != 200 || ok.Token == nil {
		t.Fatalf("verify bearer : %d %+v", st, ok)
	}
}

// ---------- OAuth web (redirections) ----------

func startWebFlow(t *testing.T, e *testEnv, idp *fakeIdP, c *tclient, body map[string]string) (authURL *url.URL) {
	t.Helper()
	var res oauthStartResponse
	if st := c.call("POST", "/sign-in/oauth", body, &res); st != 200 {
		t.Fatalf("sign-in/oauth : %d", st)
	}
	u, err := url.Parse(res.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	idp.mu.Lock()
	idp.wantChallenge = q.Get("code_challenge")
	idp.mu.Unlock()
	return u
}

func TestOAuthWebFlow(t *testing.T) {
	e, idp := idpEnv(t)
	c := e.newClient()

	u := startWebFlow(t, e, idp, c, map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/dash", "newUserCallbackURL": "https://app.example.com/welcome"})
	q := u.Query()
	if !strings.HasPrefix(u.String(), idp.srv.URL+"/authorize?") || q.Get("response_type") != "code" || q.Get("client_id") != "web-client" ||
		q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid email" || q.Get("state") == "" ||
		q.Get("redirect_uri") != e.srv.URL+"/api/auth/oauth/callback/fakeidp" {
		t.Fatalf("URL d'autorisation inattendue : %s", u)
	}

	// le state est stocké hashé
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_oauth_states WHERE state_hash = $1`, hashToken(q.Get("state"))).Scan(&n)
	if n != 1 {
		t.Fatal("state introuvable (hashé) en base")
	}

	// retour du fournisseur
	st, _, hdr := c.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(q.Get("state")), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/welcome" {
		t.Fatalf("redirection attendue vers newUserCallbackURL : %d %s", st, hdr.Get("Location"))
	}
	sd := e.session(c)
	if sd == nil || deref(sd.User.Email) != "new@example.com" || sd.User.Name != "Nouvel Utilisateur" {
		t.Fatalf("session OAuth : %+v", sd)
	}

	// le state est à usage unique
	c2 := e.newClient()
	st, _, hdr = c2.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(q.Get("state")), nil)
	if st != 302 || !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("rejeu du state : %d %s", st, hdr.Get("Location"))
	}

	// 2e connexion : callbackURL standard (utilisateur existant)
	c3 := e.newClient()
	u = startWebFlow(t, e, idp, c3, map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/dash", "newUserCallbackURL": "https://app.example.com/welcome"})
	st, _, hdr = c3.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/dash" {
		t.Fatalf("utilisateur existant : %d %s", st, hdr.Get("Location"))
	}
}

func TestOAuthWebFlowSecurity(t *testing.T) {
	e, idp := idpEnv(t)

	// callbackURL non autorisé
	e.newClient().wantCode("INVALID_REDIRECT", "POST", "/sign-in/oauth", map[string]string{"provider": "fakeidp", "callbackURL": "https://evil.example"})
	e.newClient().wantCode("OAUTH_PROVIDER_NOT_FOUND", "POST", "/sign-in/oauth", map[string]string{"provider": "nope"})

	// login CSRF : un attaquant démarre un flux, la victime (autre navigateur, sans le cookie) finit le callback
	attacker := e.newClient()
	u := startWebFlow(t, e, idp, attacker, map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/dash"})
	victim := e.newClient()
	st, _, hdr := victim.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 || !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("login CSRF non bloqué : %d %s", st, hdr.Get("Location"))
	}
	if e.session(victim) != nil {
		t.Fatal("la victime ne doit pas être connectée")
	}
	// le state de l'attaquant reste utilisable par son navigateur
	st, _, hdr = attacker.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/dash" {
		t.Fatalf("flux légitime : %d %s", st, hdr.Get("Location"))
	}

	// state falsifié / absent
	c := e.newClient()
	startWebFlow(t, e, idp, c, map[string]string{"provider": "fakeidp"})
	st, _, hdr = c.do("GET", "/oauth/callback/fakeidp?code=good-code&state=falsifie", nil)
	if !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("state falsifié accepté : %d %s", st, hdr.Get("Location"))
	}
	st, _, hdr = e.newClient().do("GET", "/oauth/callback/fakeidp?code=good-code", nil)
	if !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("state absent accepté : %d %s", st, hdr.Get("Location"))
	}

	// l'utilisateur refuse chez le fournisseur / code invalide : retour sur errorCallbackURL
	d := e.newClient()
	u = startWebFlow(t, e, idp, d, map[string]string{"provider": "fakeidp", "errorCallbackURL": "https://app.example.com/login"})
	_, _, hdr = d.do("GET", "/oauth/callback/fakeidp?error=access_denied&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if hdr.Get("Location") != "https://app.example.com/login?error=OAUTH_ACCESS_DENIED" {
		t.Fatalf("refus : %s", hdr.Get("Location"))
	}
	d2 := e.newClient()
	u = startWebFlow(t, e, idp, d2, map[string]string{"provider": "fakeidp", "errorCallbackURL": "https://app.example.com/login"})
	_, _, hdr = d2.do("GET", "/oauth/callback/fakeidp?code=mauvais-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if hdr.Get("Location") != "https://app.example.com/login?error=OAUTH_EXCHANGE_FAILED" {
		t.Fatalf("échange raté : %s", hdr.Get("Location"))
	}

	// email non garanti + compte existant (créé plus haut par le flux légitime) : ACCOUNT_NOT_LINKED
	idp.setProfile(map[string]any{"sub": "idp-user-5", "email": "new@example.com", "email_verified": false})
	f := e.newClient()
	u = startWebFlow(t, e, idp, f, map[string]string{"provider": "fakeidp", "errorCallbackURL": "https://app.example.com/login"})
	_, _, hdr = f.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if hdr.Get("Location") != "https://app.example.com/login?error=ACCOUNT_NOT_LINKED" {
		t.Fatalf("liaison non garantie : %s", hdr.Get("Location"))
	}
}

func TestOAuthLinkAndUnlinkAccounts(t *testing.T) {
	e, idp := idpEnv(t)
	c := e.newClient()
	user := e.signUp(c, "me@example.com", pw)
	e.newClient().wantCode("UNAUTHORIZED", "POST", "/link-oauth", map[string]string{"provider": "fakeidp"})

	// lier un compte fournisseur (adresse email différente : autorisé en mode liaison)
	idp.setProfile(map[string]any{"sub": "idp-user-77", "email": "autre@example.com", "email_verified": true})
	var res oauthStartResponse
	if st := c.call("POST", "/link-oauth", map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/settings", "password": pw}, &res); st != 200 {
		t.Fatalf("link-oauth : %d", st)
	}
	u, _ := url.Parse(res.URL)
	idp.mu.Lock()
	idp.wantChallenge = u.Query().Get("code_challenge")
	idp.mu.Unlock()
	st, _, hdr := c.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/settings" {
		t.Fatalf("callback liaison : %d %s", st, hdr.Get("Location"))
	}
	if sd := e.session(c); sd == nil || sd.User.ID != user.ID {
		t.Fatal("la session de l'utilisateur doit être conservée (pas de nouvel utilisateur)")
	}

	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	if len(accounts) != 2 {
		t.Fatalf("2 comptes attendus (credential + fakeidp) : %+v", accounts)
	}

	// ce compte fournisseur ne peut pas être lié à un 2e utilisateur
	other := e.newClient()
	e.signUp(other, "other@example.com", pw)
	var res2 oauthStartResponse
	other.call("POST", "/link-oauth", map[string]string{"provider": "fakeidp", "errorCallbackURL": "https://app.example.com/settings", "password": pw}, &res2)
	u2, _ := url.Parse(res2.URL)
	idp.mu.Lock()
	idp.wantChallenge = u2.Query().Get("code_challenge")
	idp.mu.Unlock()
	_, _, hdr = other.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u2.Query().Get("state")), nil)
	if hdr.Get("Location") != "https://app.example.com/settings?error=ACCOUNT_ALREADY_LINKED" {
		t.Fatalf("double liaison : %s", hdr.Get("Location"))
	}

	// délier : possible tant qu'il reste une autre méthode ; jamais la dernière
	var idpID, credID AccountID
	for _, a := range accounts {
		if a.ProviderID == "fakeidp" {
			idpID = a.ID
		} else {
			credID = a.ID
		}
	}
	c.wantStatus(200, "POST", "/unlink-account", map[string]string{"id": idpID.String(), "password": pw})
	c.wantCode("ACCOUNT_NOT_UNLINKABLE", "POST", "/unlink-account", map[string]string{"id": credID.String(), "password": pw})
	c.wantCode("ACCOUNT_NOT_UNLINKABLE", "POST", "/unlink-account", map[string]string{"id": qt.IDOf[db.AuthAccountsIDSpace](999999).String(), "password": pw})
}

func TestOAuthWebFlowTwoFactorRedirect(t *testing.T) {
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
	})
	// utilisateur avec 2FA
	c := e.newClient()
	e.signUp(c, "new@example.com", pw)
	e.pool.Exec(t.Context(), `UPDATE auth_users SET email_verified = true WHERE email = 'new@example.com'`)
	var setup twoFactorSetupResponse
	c.call("POST", "/two-factor/enable", map[string]string{"password": pw}, &setup)
	c.call("POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)}, nil)

	d := e.newClient()
	u := startWebFlow(t, e, idp, d, map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/dash"})
	st, _, hdr := d.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/dash?twoFactorRequired=1" {
		t.Fatalf("redirection 2FA : %d %s", st, hdr.Get("Location"))
	}
	if e.session(d) != nil {
		t.Fatal("aucune session avant le code 2FA")
	}
	if st := d.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0)}, nil); st != 200 || e.session(d) == nil {
		t.Fatalf("verify après OAuth : %d", st)
	}
}

func TestProviderConfigValidation(t *testing.T) {
	e := newEnv(t, nil)
	bad := []OAuthProvider{
		{},
		{ID: "x"},
		{ID: "a/b", ClientID: "c", ClientSecret: "s", AuthURL: "u", TokenURL: "t", FetchProfile: func(context.Context, *http.Client, string) (OAuthProfile, error) { return OAuthProfile{}, nil }},
		{ID: "x", ClientID: "c", AuthURL: "u"},
		{ID: "x", IDToken: &IDTokenConfig{}},
	}
	for i, p := range bad {
		if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", OAuth: OAuthConfig{Providers: []OAuthProvider{p}}}); err == nil {
			t.Fatalf("configuration %d invalide acceptée", i)
		}
	}
	good := Google("id", "secret")
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", OAuth: OAuthConfig{Providers: []OAuthProvider{good, good}}}); err == nil {
		t.Fatal("fournisseur en double accepté")
	}
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", OAuth: OAuthConfig{Providers: []OAuthProvider{Google("id", "s").WithAudiences("ios"), GitHub("id", "s"), Apple("com.app")}}}); err != nil {
		t.Fatalf("configuration valide refusée : %v", err)
	}
	// Apple : pas de flux web
	a, _ := New(Config{DB: e.pool, BaseURL: "http://localhost", OAuth: OAuthConfig{Providers: []OAuthProvider{Apple("com.app")}}})
	if a.oauth["apple"].AuthURL != "" {
		t.Fatal("Apple ne doit pas avoir de flux web")
	}
}

func TestLinkOAuthWithIDToken(t *testing.T) {
	e, idp := idpEnv(t)
	c := e.newClient()
	user := e.signUp(c, "me@example.com", pw)
	link := func(cl *tclient, token string) (int, string) {
		var er struct{ Code string }
		st := cl.call("POST", "/link-oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": token, "password": pw}, &er)
		return st, er.Code
	}

	e.newClient().wantCode("UNAUTHORIZED", "POST", "/link-oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)})
	if st, code := link(c, "a.b.c"); st != 401 || code != "INVALID_ID_TOKEN" {
		t.Fatalf("token invalide : %d %s", st, code)
	}
	// l'email du fournisseur est différent de celui du compte : autorisé en mode liaison
	if st, code := link(c, idp.jwt(t, nil)); st != 200 {
		t.Fatalf("liaison : %d %s", st, code)
	}
	if st, _ := link(c, idp.jwt(t, nil)); st != 200 { // idempotent
		t.Fatalf("liaison répétée : %d", st)
	}
	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	if len(accounts) != 2 {
		t.Fatalf("comptes : %+v", accounts)
	}

	// on se connecte ensuite via ID token : c'est bien le même utilisateur (pas un nouveau compte)
	var res authResponse
	e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res, "X-Auth-Bearer", "1", "Origin", "")
	if res.User.ID != user.ID || res.IsNewUser {
		t.Fatalf("connexion après liaison : %+v", res)
	}

	// un autre utilisateur ne peut pas s'approprier ce compte fournisseur
	other := e.newClient()
	e.signUp(other, "other@example.com", pw)
	if st, code := link(other, idp.jwt(t, nil)); st != 409 || code != "ACCOUNT_ALREADY_LINKED" {
		t.Fatalf("double liaison : %d %s", st, code)
	}
}

func TestBeforeUserCreateAppliesToOAuth(t *testing.T) {
	idp := newFakeIdP(t)
	var methods []string
	e := newEnv(t, func(c *Config) {
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
		c.Hooks.BeforeUserCreate = func(_ context.Context, d UserDraft) error {
			methods = append(methods, d.Method)
			return NewError(403, "INVITATION_REQUIRED", "Invitation requise")
		}
	})
	e.newClient().wantCode("INVITATION_REQUIRED", "POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, "Origin", "")
	if len(methods) != 1 || methods[0] != "oauth:fakeidp" {
		t.Fatalf("méthodes : %v", methods)
	}
}

// ---------- stockage et rafraîchissement des tokens du fournisseur ----------

var tokenKey = []byte("fedcba9876543210fedcba9876543210")

func tokenEnv(t *testing.T, store bool) (*testEnv, *fakeIdP) {
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}, StoreTokens: store}
		if store {
			c.OAuth.TokenEncryptionKey = tokenKey
		}
	})
	return e, idp
}

func webLogin(t *testing.T, e *testEnv, idp *fakeIdP) (userID UserID, authURL string) {
	t.Helper()
	c := e.newClient()
	u := startWebFlow(t, e, idp, c, map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/dash"})
	st, _, hdr := c.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if st != 302 {
		t.Fatalf("callback : %d %s", st, hdr.Get("Location"))
	}
	sd := e.session(c)
	if sd == nil {
		t.Fatal("session attendue")
	}
	return sd.User.ID, u.String()
}

func TestOAuthStoreTokensAndRefresh(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, authURL := webLogin(t, e, idp)
	if !strings.Contains(authURL, "access_type=offline") {
		t.Fatalf("access_type=offline attendu dans l'URL d'autorisation : %s", authURL)
	}

	// en base : chiffré, jamais en clair
	var accessEnc, refreshEnc, scope string
	var exp time.Time
	e.pool.QueryRow(t.Context(), `SELECT access_token_enc, refresh_token_enc, scope, access_token_expires_at FROM auth_accounts WHERE user_id = $1 AND provider_id = 'fakeidp'`, userID).
		Scan(&accessEnc, &refreshEnc, &scope, &exp)
	if accessEnc == "" || refreshEnc == "" || strings.Contains(accessEnc, "at-123") || strings.Contains(refreshEnc, "rt-1") {
		t.Fatalf("tokens non chiffrés : %q %q", accessEnc, refreshEnc)
	}
	if scope != "openid email" || time.Until(exp) < 55*time.Minute {
		t.Fatalf("scope %q, expiration %v", scope, exp)
	}

	// token encore valide : renvoyé tel quel, sans appel au fournisseur
	calls := idp.tokenCalls
	tok, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if err != nil || tok.AccessToken != "at-123" || tok.Scope != "openid email" || tok.ExpiresAt == nil {
		t.Fatalf("OAuthAccessToken : %+v %v", tok, err)
	}
	if idp.tokenCalls != calls {
		t.Fatal("aucun appel réseau attendu pour un token valide")
	}

	// expiré : rafraîchi (rotation du refresh token), stocké, puis resservi sans nouvel appel
	expire := func() {
		e.pool.Exec(t.Context(), `UPDATE auth_accounts SET access_token_expires_at = now() - interval '1 hour' WHERE user_id = $1`, userID)
	}
	expire()
	tok, err = e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if err != nil || tok.AccessToken != "at-refreshed-1" {
		t.Fatalf("rafraîchissement : %+v %v", tok, err)
	}
	if tok.Scope != "openid email" {
		t.Fatalf("le scope doit être conservé : %q", tok.Scope)
	}
	calls = idp.tokenCalls
	tok, _ = e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if tok.AccessToken != "at-refreshed-1" || idp.tokenCalls != calls {
		t.Fatalf("le token rafraîchi doit être mis en cache : %+v", tok)
	}
	// 2e rafraîchissement : utilise le refresh token tourné (rt-2) ; l'ancien (rt-1) serait refusé
	expire()
	tok, err = e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	if err != nil || tok.AccessToken != "at-refreshed-2" {
		t.Fatalf("2e rafraîchissement : %+v %v", tok, err)
	}

	// accès révoqué chez le fournisseur : erreur propre, pas de panique
	expire()
	idp.mu.Lock()
	idp.refresh = "revoque"
	idp.mu.Unlock()
	_, err = e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp")
	var ae *Error
	if !errors.As(err, &ae) || ae.Code != "OAUTH_TOKEN_UNAVAILABLE" {
		t.Fatalf("OAUTH_TOKEN_UNAVAILABLE attendu : %v", err)
	}

	// cas limites
	if _, err := e.auth.OAuthAccessToken(t.Context(), qt.IDOf[db.AuthUsersIDSpace](999999), "fakeidp"); !errors.As(err, &ae) || ae.Code != "OAUTH_TOKEN_UNAVAILABLE" {
		t.Fatalf("utilisateur sans compte : %v", err)
	}
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "nope"); !errors.As(err, &ae) || ae.Code != "OAUTH_PROVIDER_NOT_FOUND" {
		t.Fatalf("fournisseur inconnu : %v", err)
	}
}

func TestOAuthTokenNotRefreshableWithoutRefreshToken(t *testing.T) {
	e, idp := tokenEnv(t, true)
	userID, _ := webLogin(t, e, idp)
	e.pool.Exec(t.Context(), `UPDATE auth_accounts SET refresh_token_enc = NULL, access_token_expires_at = now() - interval '1 hour' WHERE user_id = $1`, userID)
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err == nil {
		t.Fatal("un token expiré sans refresh token doit échouer")
	}
	// un token sans date d'expiration (ex. GitHub) reste valable
	e.pool.Exec(t.Context(), `UPDATE auth_accounts SET access_token_expires_at = NULL WHERE user_id = $1`, userID)
	if tok, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err != nil || tok.AccessToken != "at-123" || tok.ExpiresAt != nil {
		t.Fatalf("token sans expiration : %+v %v", tok, err)
	}
}

func TestOAuthTokensNotStoredByDefault(t *testing.T) {
	e, idp := tokenEnv(t, false)
	userID, authURL := webLogin(t, e, idp)
	if strings.Contains(authURL, "access_type") {
		t.Fatal("les paramètres offline ne doivent être demandés qu'avec StoreTokens")
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND (access_token_enc IS NOT NULL OR refresh_token_enc IS NOT NULL)`, userID).Scan(&n)
	if n != 0 {
		t.Fatal("aucun token ne doit être stocké sans StoreTokens")
	}
	if _, err := e.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err == nil {
		t.Fatal("OAuthAccessToken doit échouer sans StoreTokens")
	}
	e2 := newEnv(t, nil)
	if _, err := New(Config{DB: e2.pool, BaseURL: "http://localhost", OAuth: OAuthConfig{Providers: []OAuthProvider{idp.provider()}, StoreTokens: true, TokenEncryptionKey: []byte("trop-court")}}); err == nil {
		t.Fatal("StoreTokens exige une clé de 32 octets")
	}
}

func TestOAuthTokensStoredOnLinkAndKeptWhenNoNewRefreshToken(t *testing.T) {
	e, idp := tokenEnv(t, true)
	c := e.newClient()
	user := e.signUp(c, "me@example.com", pw)
	var res oauthStartResponse
	c.call("POST", "/link-oauth", map[string]string{"provider": "fakeidp", "callbackURL": "https://app.example.com/settings", "password": pw}, &res)
	u, _ := url.Parse(res.URL)
	idp.mu.Lock()
	idp.wantChallenge = u.Query().Get("code_challenge")
	idp.mu.Unlock()
	c.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	if tok, err := e.auth.OAuthAccessToken(t.Context(), user.ID, "fakeidp"); err != nil || tok.AccessToken != "at-123" {
		t.Fatalf("token après liaison : %+v %v", tok, err)
	}

	// reconnexion : le fournisseur ne renvoie pas de refresh token (comme Google après le 1er consentement)
	// -> l'ancien est conservé
	idp.mu.Lock()
	idp.refresh = ""
	idp.mu.Unlock()
	c2 := e.newClient()
	u2 := startWebFlow(t, e, idp, c2, map[string]string{"provider": "fakeidp"})
	c2.do("GET", "/oauth/callback/fakeidp?code=good-code&state="+url.QueryEscape(u2.Query().Get("state")), nil)
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND refresh_token_enc IS NOT NULL`, user.ID).Scan(&n)
	if n != 1 {
		t.Fatal("le refresh token existant doit être conservé")
	}
}
