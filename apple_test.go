package authgo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	appleServicesID = "com.example.web"
	appleTeamID     = "TEAM123456"
	appleKeyID      = "KEY1234567"
)

// appleTokenHandler simule le token endpoint d'Apple : il vérifie le secret client (JWT ES256 signé par la
// clé du développeur) et renvoie un id_token. Le nom de l'utilisateur n'y figure jamais (comme chez Apple).
func (f *fakeIdP) appleTokenHandler(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	deny := func(secretProblem bool) {
		if secretProblem {
			f.appleSecretErrors++
		}
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
	}

	var rc jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(r.Form.Get("client_secret"), &rc, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != appleKeyID {
			return nil, errors.New("kid inattendu")
		}
		return f.applePub, nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !tok.Valid || rc.Issuer != appleTeamID || rc.Subject != appleServicesID ||
		len(rc.Audience) != 1 || rc.Audience[0] != "https://appleid.apple.com" || r.Form.Get("client_id") != appleServicesID ||
		rc.ExpiresAt.Sub(rc.IssuedAt.Time).Minutes() > 10 {
		deny(true)
		return
	}
	sum := sha256Base64URL(r.Form.Get("code_verifier"))
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-code" || sum != f.wantChallenge {
		deny(false)
		return
	}
	idToken, err := f.mint(func(cl, h map[string]any) {
		cl["aud"] = appleServicesID
		cl["sub"] = "apple-user-1"
		cl["email"] = "awa@example.com"
		cl["email_verified"] = "true" // Apple renvoie parfois une chaîne
		delete(cl, "name")            // jamais de nom dans l'id_token Apple
	})
	if err != nil {
		w.WriteHeader(500)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "apple-at", "id_token": idToken, "token_type": "Bearer", "expires_in": 3600})
}

func newAppleKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func appleEnv(t *testing.T) (*testEnv, *fakeIdP) {
	t.Helper()
	idp := newFakeIdP(t)
	key, pemStr := newAppleKey(t, elliptic.P256())
	idp.applePub = &key.PublicKey
	apple := AppleWeb(appleServicesID, appleTeamID, appleKeyID, pemStr)
	apple.AuthURL = idp.srv.URL + "/authorize"
	apple.TokenURL = idp.srv.URL + "/apple-token"
	apple.IDToken.JWKSURL = idp.srv.URL + "/jwks"
	apple.IDToken.Issuers = []string{"https://idp.test"}
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{frontOrigin}
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{apple, idp.provider()}}
	})
	return e, idp
}

// postForm envoie un POST application/x-www-form-urlencoded, comme le fait le navigateur au retour d'Apple.
func (c *tclient) postForm(path string, form url.Values, origin string) (int, http.Header) {
	c.e.t.Helper()
	req, _ := http.NewRequest("POST", c.e.srv.URL+"/api/auth"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	res, err := c.h.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode, res.Header
}

func (c *tclient) get(rawURL string) (int, http.Header) {
	c.e.t.Helper()
	res, err := c.h.Get(rawURL)
	if err != nil {
		c.e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode, res.Header
}

func startApple(t *testing.T, e *testEnv, idp *fakeIdP, c *tclient, body map[string]string) (state string, setCookie string) {
	t.Helper()
	body["provider"] = "apple"
	st, raw, hdr := c.do("POST", "/sign-in/oauth", body)
	if st != 200 {
		t.Fatalf("sign-in/oauth : %d %s", st, raw)
	}
	var res oauthStartResponse
	_ = json.Unmarshal(raw, &res)
	u, _ := url.Parse(res.URL)
	q := u.Query()
	if q.Get("response_mode") != "form_post" || q.Get("scope") != "name email" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("URL d'autorisation : %s", u)
	}
	idp.mu.Lock()
	idp.wantChallenge = q.Get("code_challenge")
	idp.mu.Unlock()
	return q.Get("state"), strings.Join(hdr["Set-Cookie"], "\n")
}

func TestAppleWebFlow(t *testing.T) {
	e, idp := appleEnv(t)
	c := e.newClient()
	const appleOrigin = "https://appleid.apple.com"
	completePrefix := e.srv.URL + "/api/auth/oauth/callback/apple/complete?ticket="

	state, cookie := startApple(t, e, idp, c, map[string]string{"callbackURL": frontOrigin + "/dash", "newUserCallbackURL": frontOrigin + "/welcome"})
	if !strings.Contains(cookie, "SameSite=None") || !strings.Contains(cookie, "auth_oauth_state=") {
		t.Fatalf("le cookie de liaison doit être SameSite=None pour un retour form_post : %s", cookie)
	}

	// retour d'Apple : POST cross-site (Origin apple) accepté malgré la protection CSRF
	form := url.Values{"state": {state}, "code": {"good-code"},
		"user": {`{"name":{"firstName":"Awa","lastName":"Diop"},"email":"awa@example.com"}`}}
	st, hdr := c.postForm("/oauth/callback/apple", form, appleOrigin)
	loc := hdr.Get("Location")
	if st != 303 || !strings.HasPrefix(loc, completePrefix) {
		t.Fatalf("303 vers la fin de connexion attendu : %d %s", st, loc)
	}
	if e.session(c) != nil {
		t.Fatal("aucune session ne doit être ouverte par le POST cross-site lui-même")
	}

	// 2e temps : GET (navigation top-level) -> session + redirection vers newUserCallbackURL
	st, hdr = c.get(loc)
	if st != 302 || hdr.Get("Location") != frontOrigin+"/welcome" {
		t.Fatalf("fin de connexion : %d %s", st, hdr.Get("Location"))
	}
	sd := e.session(c)
	if sd == nil || deref(sd.User.Email) != "awa@example.com" || sd.User.Name != "Awa Diop" || !sd.User.EmailVerified {
		t.Fatalf("session Apple : %+v", sd)
	}
	if idp.appleSecretErrors != 0 {
		t.Fatalf("le secret client ES256 a été refusé %d fois", idp.appleSecretErrors)
	}

	// le billet est à usage unique
	st, hdr = e.newClient().get(loc)
	if st != 302 || !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("rejeu du billet : %d %s", st, hdr.Get("Location"))
	}

	// 2e connexion du même utilisateur : pas de newUserCallbackURL, et pas de nom dans la requête
	c2 := e.newClient()
	state2, _ := startApple(t, e, idp, c2, map[string]string{"callbackURL": frontOrigin + "/dash", "newUserCallbackURL": frontOrigin + "/welcome"})
	_, hdr = c2.postForm("/oauth/callback/apple", url.Values{"state": {state2}, "code": {"good-code"}}, appleOrigin)
	st, hdr = c2.get(hdr.Get("Location"))
	if st != 302 || hdr.Get("Location") != frontOrigin+"/dash" {
		t.Fatalf("utilisateur existant : %d %s", st, hdr.Get("Location"))
	}
	if sd := e.session(c2); sd == nil || sd.User.ID != e.session(c).User.ID {
		t.Fatal("même utilisateur attendu")
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_users`).Scan(&n)
	if n != 1 {
		t.Fatalf("1 seul utilisateur attendu : %d", n)
	}
}

func TestAppleWebFlowSecurity(t *testing.T) {
	e, idp := appleEnv(t)
	const appleOrigin = "https://appleid.apple.com"

	// login CSRF : la victime (autre navigateur, sans le cookie de liaison) finit le flux de l'attaquant
	attacker := e.newClient()
	state, _ := startApple(t, e, idp, attacker, map[string]string{"callbackURL": frontOrigin + "/dash"})
	victim := e.newClient()
	st, hdr := victim.postForm("/oauth/callback/apple", url.Values{"state": {state}, "code": {"good-code"}}, appleOrigin)
	if st != 303 || !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("login CSRF non bloqué : %d %s", st, hdr.Get("Location"))
	}
	if e.session(victim) != nil {
		t.Fatal("la victime ne doit pas être connectée")
	}

	// billet volé : un autre navigateur, sans cookie ou avec le cookie d'un autre flux, ne peut pas l'utiliser
	_, hdr = attacker.postForm("/oauth/callback/apple", url.Values{"state": {state}, "code": {"good-code"}}, appleOrigin)
	ticketURL := hdr.Get("Location")
	if !strings.Contains(ticketURL, "ticket=") {
		t.Fatalf("billet attendu : %s", ticketURL)
	}
	thief := e.newClient()
	startApple(t, e, idp, thief, map[string]string{}) // le voleur a SON cookie de liaison, pas celui de la victime
	st, hdr = thief.get(ticketURL)
	if !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") || e.session(thief) != nil {
		t.Fatalf("billet volé accepté : %d %s", st, hdr.Get("Location"))
	}
	// il est consommé : même le propriétaire ne peut plus l'utiliser
	_, hdr = attacker.get(ticketURL)
	if !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("billet déjà consommé : %s", hdr.Get("Location"))
	}

	// état falsifié / absent
	c := e.newClient()
	startApple(t, e, idp, c, map[string]string{})
	_, hdr = c.postForm("/oauth/callback/apple", url.Values{"state": {"falsifie"}, "code": {"good-code"}}, appleOrigin)
	if !strings.Contains(hdr.Get("Location"), "error=INVALID_STATE") {
		t.Fatalf("state falsifié : %s", hdr.Get("Location"))
	}

	// l'utilisateur annule chez Apple : retour sur errorCallbackURL
	d := e.newClient()
	s2, _ := startApple(t, e, idp, d, map[string]string{"errorCallbackURL": frontOrigin + "/login"})
	st, hdr = d.postForm("/oauth/callback/apple", url.Values{"state": {s2}, "error": {"user_cancelled_authorize"}}, appleOrigin)
	if st != 303 || hdr.Get("Location") != frontOrigin+"/login?error=OAUTH_ACCESS_DENIED" {
		t.Fatalf("annulation : %d %s", st, hdr.Get("Location"))
	}

	// le POST cross-site n'est toléré que sur le callback : pas d'exception pour le reste de l'API
	e.signUp(e.newClient(), "x@example.com", pw)
	st, _ = e.newClient().postForm("/sign-in/email", url.Values{"email": {"x@example.com"}, "password": {pw}}, appleOrigin)
	if st != 403 {
		t.Fatalf("POST cross-site sur /sign-in/email : %d, 403 attendu", st)
	}

	// méthodes croisées : GET sur un fournisseur form_post, POST sur un fournisseur classique
	e.newClient().wantCode("OAUTH_FLOW_UNSUPPORTED", "GET", "/oauth/callback/apple?code=x&state=y", nil)
	st, _ = e.newClient().postForm("/oauth/callback/fakeidp", url.Values{"state": {"x"}}, appleOrigin)
	if st != 400 {
		t.Fatalf("POST sur un fournisseur classique : %d", st)
	}
}

func TestAppleWebAlsoAcceptsNativeIDToken(t *testing.T) {
	e, idp := appleEnv(t)
	mk := func(aud string) string {
		return idp.jwt(t, func(cl, h map[string]any) {
			cl["aud"] = aud
			cl["sub"] = "apple-user-9"
			cl["email"] = "ios@example.com"
		})
	}
	var res authResponse
	st := e.newClient().call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "apple", "idToken": mk(appleServicesID)}, &res, "X-Auth-Bearer", "1", "Origin", "")
	if st != 200 || deref(res.User.Email) != "ios@example.com" {
		t.Fatalf("ID token à l'audience du Services ID : %d %+v", st, res)
	}
	// un bundle ID n'est accepté que s'il est déclaré via WithAudiences
	e.newClient().wantCode("INVALID_ID_TOKEN", "POST", "/sign-in/oauth/id-token", map[string]string{"provider": "apple", "idToken": mk("com.example.ios")}, "Origin", "")
}

func TestAppleWebConfigValidation(t *testing.T) {
	e := newEnv(t, nil)
	_, goodPEM := newAppleKey(t, elliptic.P256())
	_, p384PEM := newAppleKey(t, elliptic.P384())
	base := func(p OAuthProvider, baseURL string) error {
		_, err := New(Config{DB: e.pool, BaseURL: baseURL, OAuth: OAuthConfig{Providers: []OAuthProvider{p}}})
		return err
	}
	if err := base(AppleWeb("svc", "TEAM", "KEY", goodPEM), "https://api.example.com"); err != nil {
		t.Fatalf("configuration valide refusée : %v", err)
	}
	if err := base(AppleWeb("svc", "TEAM", "KEY", goodPEM), "http://localhost:8080"); err != nil {
		t.Fatalf("localhost en http doit rester possible : %v", err)
	}
	if err := base(AppleWeb("svc", "TEAM", "KEY", goodPEM), "http://api.example.com"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("form_post en http (hors localhost) doit être refusé : %v", err)
	}
	if err := base(AppleWeb("svc", "TEAM", "KEY", "pas un pem"), "https://api.example.com"); err == nil || !strings.Contains(err.Error(), "Apple") {
		t.Fatalf("PEM invalide : %v", err)
	}
	if err := base(AppleWeb("svc", "TEAM", "KEY", p384PEM), "https://api.example.com"); err == nil {
		t.Fatal("seule la courbe P-256 est acceptée")
	}
	// Apple natif (sans flux web) reste utilisable en http
	if err := base(Apple("com.example.ios"), "http://api.example.com"); err != nil {
		t.Fatalf("Apple natif : %v", err)
	}
}

func TestAppleClientSecretClaims(t *testing.T) {
	key, _ := newAppleKey(t, elliptic.P256())
	secret, err := appleClientSecret(key, appleTeamID, appleKeyID, appleServicesID, timeNow())
	if err != nil {
		t.Fatal(err)
	}
	var rc jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(secret, &rc, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }, jwt.WithValidMethods([]string{"ES256"}))
	if err != nil || tok.Header["kid"] != appleKeyID || rc.Issuer != appleTeamID || rc.Subject != appleServicesID {
		t.Fatalf("secret client : %v %+v %v", err, rc, tok.Header)
	}
}

func sha256Base64URL(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func timeNow() time.Time { return time.Now() }
