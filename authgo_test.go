package authgo

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const pw = "correct-horse-battery"

func TestEmailPasswordFlow(t *testing.T) {
	e := newEnv(t, nil)
	c := e.c

	user := e.signUp(c, "Alice@Example.com", pw)
	if deref(user.Email) != "alice@example.com" {
		t.Fatalf("email non normalisé : %q", deref(user.Email))
	}
	if sd := e.session(c); sd == nil || sd.User.ID != user.ID {
		t.Fatalf("pas de session après l'inscription : %+v", sd)
	}

	// doublon
	c2 := e.newClient()
	c2.wantCode("USER_ALREADY_EXISTS", "POST", "/sign-up/email", map[string]string{"name": "x", "email": "alice@example.com", "password": pw})
	// validations
	c2.wantCode("INVALID_EMAIL", "POST", "/sign-up/email", map[string]string{"name": "x", "email": "pas-un-email", "password": pw})
	c2.wantCode("PASSWORD_TOO_SHORT", "POST", "/sign-up/email", map[string]string{"name": "x", "email": "b@example.com", "password": "court"})

	// déconnexion
	c.wantStatus(200, "POST", "/sign-out", nil)
	if sd := e.session(c); sd != nil {
		t.Fatal("la session devrait être nulle après sign-out")
	}

	// mauvais identifiants : même erreur pour mot de passe faux et email inconnu
	c.wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": "mauvais-mot-de-passe"})
	c.wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "inconnu@example.com", "password": pw})

	// connexion OK
	var res authResponse
	if st := c.call("POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": pw}, &res); st != 200 || res.User.ID != user.ID {
		t.Fatalf("sign-in : %d %+v", st, res)
	}
	if res.Token != nil {
		t.Fatal("le token ne doit pas être dans le corps en mode cookie")
	}

	// mise à jour du profil
	var upd userResponse
	if st := c.call("POST", "/update-user", map[string]string{"name": "  Alice B  "}, &upd); st != 200 || upd.User.Name != "Alice B" {
		t.Fatalf("update-user : %d %+v", st, upd)
	}

	// sessions multiples
	other := e.newClient()
	other.call("POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": pw}, nil)
	var list []Session
	c.call("GET", "/list-sessions", nil, &list)
	if len(list) != 2 {
		t.Fatalf("2 sessions attendues, %d reçues", len(list))
	}
	current := 0
	var otherID SessionID
	for _, s := range list {
		if s.Current {
			current++
		} else {
			otherID = s.ID
		}
	}
	if current != 1 {
		t.Fatalf("exactement 1 session courante attendue, %d", current)
	}
	c.wantStatus(200, "POST", "/revoke-session", map[string]string{"id": otherID.String()})
	if sd := e.session(other); sd != nil {
		t.Fatal("la session révoquée doit être invalide")
	}
	c.wantCode("SESSION_NOT_FOUND", "POST", "/revoke-session", map[string]string{"id": otherID.String()})

	// non authentifié
	e.newClient().wantCode("UNAUTHORIZED", "GET", "/list-sessions", nil)

	// changement de mot de passe + révocation des autres sessions
	third := e.newClient()
	third.call("POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": pw}, nil)
	c.wantCode("INVALID_PASSWORD", "POST", "/change-password", map[string]any{"currentPassword": "faux", "newPassword": "nouveau-mot-de-passe"})
	c.wantStatus(200, "POST", "/change-password", map[string]any{"currentPassword": pw, "newPassword": "nouveau-mot-de-passe", "revokeOtherSessions": true})
	if sd := e.session(third); sd != nil {
		t.Fatal("revokeOtherSessions n'a pas révoqué l'autre session")
	}
	if sd := e.session(c); sd == nil {
		t.Fatal("la session courante doit survivre")
	}
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": pw})
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "alice@example.com", "password": "nouveau-mot-de-passe"})
}

func TestSessionStoredHashedAndCookieFlags(t *testing.T) {
	e := newEnv(t, nil)
	_, _, hdr := e.c.do("POST", "/sign-up/email", map[string]string{"name": "A", "email": "a@example.com", "password": pw})
	cookie := hdr.Get("Set-Cookie")
	for _, want := range []string{"auth_session=", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(cookie, want) {
			t.Fatalf("cookie sans %q : %s", want, cookie)
		}
	}
	token := strings.TrimPrefix(strings.SplitN(cookie, ";", 2)[0], "auth_session=")
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_sessions WHERE token_hash = $1`, token).Scan(&n)
	if n != 0 {
		t.Fatal("le token brut ne doit jamais être en base")
	}
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_sessions WHERE token_hash = $1`, hashToken(token)).Scan(&n)
	if n != 1 {
		t.Fatal("le hash du token doit être en base")
	}
}

func TestBearerMode(t *testing.T) {
	e := newEnv(t, nil)
	c := e.newClient()
	var res authResponse
	st := c.call("POST", "/sign-up/email", map[string]string{"name": "A", "email": "a@example.com", "password": pw}, &res, "X-Auth-Bearer", "1", "Origin", "")
	if st != 200 || res.Token == nil {
		t.Fatalf("token bearer attendu : %d %+v", st, res)
	}
	if _, _, hdr := e.newClient().do("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, "X-Auth-Bearer", "1", "Origin", ""); hdr.Get("Set-Cookie") != "" {
		t.Fatalf("aucun cookie en mode bearer : %s", hdr.Get("Set-Cookie"))
	}
	// sans cookie, avec seulement l'en-tête Authorization
	fresh := e.newClient()
	var sd *SessionData
	fresh.call("GET", "/get-session", nil, &sd, "Authorization", "Bearer "+*res.Token)
	if sd == nil || deref(sd.User.Email) != "a@example.com" {
		t.Fatalf("session bearer introuvable : %+v", sd)
	}
	fresh.call("GET", "/get-session", nil, &sd, "Authorization", "Bearer faux-token")
}

func TestCSRFOrigin(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TrustedOrigins = []string{"https://app.example.com"} })
	c := e.c
	e.signUp(c, "a@example.com", pw)
	// origine inconnue avec cookie de session
	c.wantCode("INVALID_ORIGIN", "POST", "/update-user", map[string]string{"name": "pirate"}, "Origin", "https://evil.example")
	// sans Origin mais avec cookie : refusé
	c.wantCode("INVALID_ORIGIN", "POST", "/update-user", map[string]string{"name": "pirate"}, "Origin", "")
	// origine de confiance : OK
	st, _, hdr := c.do("POST", "/update-user", map[string]string{"name": "ok"}, "Origin", "https://app.example.com")
	if st != 200 || hdr.Get("Access-Control-Allow-Origin") != "https://app.example.com" || hdr.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("CORS : %d %v", st, hdr)
	}
	// préflight
	st, _, hdr = c.do("OPTIONS", "/sign-in/email", nil, "Origin", "https://app.example.com")
	if st != 204 || !strings.Contains(hdr.Get("Access-Control-Allow-Methods"), "POST") {
		t.Fatalf("préflight : %d %v", st, hdr)
	}
	st, _, hdr = c.do("OPTIONS", "/sign-in/email", nil, "Origin", "https://evil.example")
	if st != 204 || hdr.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("préflight d'une origine inconnue : %d %v", st, hdr)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RateLimit = RateLimitConfig{Max: 3, Window: time.Minute} })
	body := map[string]string{"email": "x@example.com", "password": "nimporte-quoi-123"}
	for i := 0; i < 3; i++ {
		e.c.wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", body)
	}
	st, _, hdr := e.c.do("POST", "/sign-in/email", body)
	if st != 429 || hdr.Get("Retry-After") == "" {
		t.Fatalf("429 + Retry-After attendus : %d %v", st, hdr)
	}
}

func TestPasswordReset(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TrustedOrigins = []string{"https://app.example.com"} })
	c := e.c
	e.signUp(c, "a@example.com", pw)

	// email inconnu : même réponse, aucun email
	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "inconnu@example.com"})
	// redirection non autorisée
	e.newClient().wantCode("INVALID_REDIRECT", "POST", "/request-password-reset", map[string]string{"email": "a@example.com", "redirectTo": "https://evil.example/reset"})

	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "a@example.com", "redirectTo": "https://app.example.com/reset"})
	mail := recv(t, e.resetCh)
	u, _ := url.Parse(mail.URL)
	if u.Host != "app.example.com" || u.Path != "/reset" || u.Query().Get("token") != mail.Token {
		t.Fatalf("lien de reset inattendu : %s", mail.URL)
	}
	select {
	case m := <-e.resetCh:
		t.Fatalf("un seul email attendu, reçu aussi : %+v", m)
	case <-time.After(150 * time.Millisecond):
	}

	other := e.newClient()
	other.wantCode("INVALID_TOKEN", "POST", "/reset-password", map[string]string{"token": "faux", "newPassword": "tres-bon-mot-de-passe"})
	other.wantCode("PASSWORD_TOO_SHORT", "POST", "/reset-password", map[string]string{"token": mail.Token, "newPassword": "court"})
	other.wantStatus(200, "POST", "/reset-password", map[string]string{"token": mail.Token, "newPassword": "tres-bon-mot-de-passe"})
	// usage unique
	other.wantCode("INVALID_TOKEN", "POST", "/reset-password", map[string]string{"token": mail.Token, "newPassword": "autre-mot-de-passe-1"})
	// toutes les sessions sont révoquées
	if sd := e.session(c); sd != nil {
		t.Fatal("le reset doit révoquer les sessions existantes")
	}
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": "tres-bon-mot-de-passe"})
}

func TestEmailVerification(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.EmailAndPassword.RequireEmailVerification = true
	})
	c := e.c
	var res authResponse
	c.call("POST", "/sign-up/email", map[string]string{"name": "A", "email": "a@example.com", "password": pw, "callbackURL": "https://app.example.com/ok"}, &res)
	if !res.VerificationRequired || e.session(c) != nil {
		t.Fatal("pas de session tant que l'email n'est pas vérifié")
	}
	mail := recv(t, e.verifCh)

	c.wantCode("EMAIL_NOT_VERIFIED", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	recv(t, e.verifCh) // un nouveau lien est envoyé à chaque tentative

	// token invalide
	c.wantCode("INVALID_TOKEN", "GET", "/verify-email?token=faux", nil)

	// clic sur le lien (le plus récent invalide les précédents)
	st, _, _ := c.do("GET", "/verify-email?token="+url.QueryEscape(mail.Token), nil)
	if st != 400 {
		t.Fatalf("l'ancien lien doit être invalidé par le plus récent, statut %d", st)
	}
	c.wantStatus(200, "POST", "/send-verification-email", map[string]string{"email": "a@example.com", "callbackURL": "https://app.example.com/ok"})
	mail = recv(t, e.verifCh)
	st, _, hdr := c.do("GET", strings.TrimPrefix(mail.URL, e.srv.URL+"/api/auth"), nil)
	if st != 302 || hdr.Get("Location") != "https://app.example.com/ok" {
		t.Fatalf("redirection attendue vers le front : %d %s", st, hdr.Get("Location"))
	}
	c.wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	// callbackURL non autorisé
	c.wantCode("INVALID_REDIRECT", "POST", "/send-verification-email", map[string]string{"email": "a@example.com", "callbackURL": "https://evil.example"})
}

func TestUpdateUserValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.signUp(e.c, "a@example.com", pw)
	e.c.wantCode("INVALID_NAME", "POST", "/update-user", map[string]string{"name": "   "})
	e.c.wantStatus(200, "POST", "/update-user", map[string]string{"image": "https://img.example/a.png"})
	var upd userResponse
	e.c.call("POST", "/update-user", map[string]string{"image": ""}, &upd)
	if upd.User.Image != nil {
		t.Fatal("image vide = suppression de l'image")
	}
}

func TestUnknownRoute(t *testing.T) {
	e := newEnv(t, nil)
	e.c.wantCode("NOT_FOUND", "GET", "/n-existe-pas", nil)
}

func TestHooks(t *testing.T) {
	var created []string
	var sessions []string
	e := newEnv(t, func(c *Config) {
		c.Hooks.BeforeUserCreate = func(_ context.Context, d UserDraft) error {
			switch {
			case strings.HasSuffix(d.Email, "@spam.example"):
				return errors.New("domaine interdit") // erreur quelconque => USER_CREATION_REJECTED
			case d.Name == "Inviteur":
				return NewError(403, "INVITATION_REQUIRED", "Une invitation est nécessaire")
			}
			created = append(created, d.Method+":"+d.Email)
			return nil
		}
		c.Hooks.OnSessionCreated = func(_ context.Context, ev SessionEvent) error {
			sessions = append(sessions, deref(ev.User.Email))
			return errors.New("l'erreur d'un hook de session ne doit pas casser la connexion")
		}
	})
	c := e.newClient()
	c.wantCode("USER_CREATION_REJECTED", "POST", "/sign-up/email", map[string]string{"name": "x", "email": "bot@spam.example", "password": pw})
	c.wantCode("INVITATION_REQUIRED", "POST", "/sign-up/email", map[string]string{"name": "Inviteur", "email": "a@example.com", "password": pw})
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_users`).Scan(&n)
	if n != 0 {
		t.Fatalf("aucun compte ne doit être créé quand le hook refuse : %d", n)
	}

	e.signUp(c, "ok@example.com", pw)
	if len(created) != 1 || created[0] != "email:ok@example.com" {
		t.Fatalf("BeforeUserCreate : %v", created)
	}
	if len(sessions) != 1 || sessions[0] != "ok@example.com" {
		t.Fatalf("OnSessionCreated après inscription : %v", sessions)
	}
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "ok@example.com", "password": pw})
	if len(sessions) != 2 {
		t.Fatalf("OnSessionCreated après connexion : %v", sessions)
	}
}

func TestSecurityHardening(t *testing.T) {
	// argon2id : paramètres hors bornes rejetés sans allocation
	if verifyPassword("x", "$argon2id$v=19$m=99999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("m hors borne accepté")
	}
	if verifyPassword("x", "$argon2id$v=19$m=19456,t=99,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("t hors borne accepté")
	}

	tokCh := make(chan string, 1)
	e := newEnv(t, func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
		c.MagicLink = MagicLinkConfig{
			AutoSignUp: true,
			Send: func(_ context.Context, m MagicLinkPayload) error {
				select {
				case tokCh <- m.Token:
				default:
				}
				return nil
			},
		}
	})
	c := e.c
	e.signUp(c, "hard@example.com", pw)

	// Image : schéma javascript: / data: refusé ; en-tête nosniff présent
	c.wantCode("INVALID_IMAGE", "POST", "/update-user", map[string]string{"image": "javascript:alert(1)"})
	c.wantCode("INVALID_IMAGE", "POST", "/update-user", map[string]string{"image": "data:image/png;base64,AAAA"})
	st, _, hdr := c.do("GET", "/get-session", nil)
	if st != 200 || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff manquant : %d %q", st, hdr.Get("X-Content-Type-Options"))
	}

	// User-Agent multi-octets > 255 octets + octet UTF-8 invalide : pas de 500
	badUA := strings.Repeat("é", 150) + "\xff"
	st, _, _ = e.newClient().do("POST", "/sign-in/email", map[string]string{"email": "hard@example.com", "password": pw}, "User-Agent", badUA)
	if st != 200 {
		t.Fatalf("sign-in avec User-Agent UTF-8 tronqué/invalide : %d", st)
	}

	// Step-up TOTP pour un compte sans mot de passe ayant la 2FA active
	ml := e.newClient()
	ml.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "nopw2fa@example.com"})
	var sentTok string
	select {
	case sentTok = <-tokCh:
	case <-time.After(3 * time.Second):
		t.Fatal("magic link non envoyé")
	}
	ml.wantStatus(200, "POST", "/magic-link/verify", map[string]string{"token": sentTok})
	var setup twoFactorSetupResponse
	ml.call("POST", "/two-factor/enable", map[string]string{}, &setup)
	ml.wantStatus(200, "POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)})
	ml.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/regenerate-backup-codes", map[string]string{})
	ml.wantStatus(200, "POST", "/two-factor/regenerate-backup-codes", map[string]string{"code": totpAt(t, setup.Secret, 0)})

	// clientIP : lecture depuis la droite de X-Forwarded-For et priorité à X-Real-IP
	eProxy := newEnv(t, func(c *Config) {
		c.TrustProxyHeaders = true
		c.TrustedProxyCount = 2
		c.RateLimit = RateLimitConfig{Window: time.Minute, Max: 50, AccountWindow: time.Minute, AccountMax: 3}
	})
	reqProxy := func(xff, xri string) string {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.99:1234"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if xri != "" {
			r.Header.Set("X-Real-IP", xri)
		}
		return eProxy.auth.clientIP(r)
	}
	if got := reqProxy("1.2.3.4, 198.51.100.5, 10.0.0.1", ""); got != "198.51.100.5" {
		t.Fatalf("clientIP XFF 2 hops = %q", got)
	}
	if got := reqProxy("1.2.3.4, 198.51.100.5", "203.0.113.7"); got != "203.0.113.7" {
		t.Fatalf("clientIP X-Real-IP = %q", got)
	}

	// Lockout par compte même si l'IP change
	eProxy.signUp(eProxy.newClient(), "lock@example.com", pw)
	for i := 0; i < 3; i++ {
		eProxy.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email",
			map[string]string{"email": "lock@example.com", "password": "wrong"},
			"X-Forwarded-For", "198.51.100."+string(rune('1'+i))+", 10.0.0.1")
	}
	eProxy.newClient().wantCode("TOO_MANY_REQUESTS", "POST", "/sign-in/email",
		map[string]string{"email": "lock@example.com", "password": pw},
		"X-Forwarded-For", "198.51.100.99, 10.0.0.1")

	// changePassword révoque les appareils de confiance (kindTrustedDevice)
	ch := eProxy.newClient()
	uLock := eProxy.signUp(ch, "tdrev@example.com", pw)
	if err := eProxy.auth.dbInsertVerification(t.Context(), uLock.ID, kindTrustedDevice, hashToken("td-1"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ch.wantStatus(200, "POST", "/change-password", map[string]string{"currentPassword": pw, "newPassword": "new-secure-password-123"})
	if n := rowCount(t, eProxy, `SELECT count(*) FROM auth_verifications WHERE user_id = $1 AND kind = 'trusted_device'`, uLock.ID.Int64()); n != 0 {
		t.Fatalf("trusted_device non révoqué après change-password : %d", n)
	}
}

type spyRateLimitStore struct {
	allowCalls   int
	blockedCalls int
	resetCalls   int
	err          error
}

func (s *spyRateLimitStore) Allow(context.Context, string, int, time.Duration) (bool, error) {
	s.allowCalls++
	return s.err == nil, s.err
}

func (s *spyRateLimitStore) Blocked(context.Context, string, int, time.Duration) (bool, error) {
	s.blockedCalls++
	return false, s.err
}

func (s *spyRateLimitStore) Reset(context.Context, string) error {
	s.resetCalls++
	return s.err
}

func TestCustomRateLimitStore(t *testing.T) {
	spy := &spyRateLimitStore{}
	e := newEnv(t, func(c *Config) {
		c.RateLimit = RateLimitConfig{Window: time.Minute, Max: 10, Store: spy}
	})
	e.signUp(e.c, "spy@example.com", pw)
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "spy@example.com", "password": pw})
	if spy.allowCalls == 0 || spy.blockedCalls == 0 || spy.resetCalls == 0 {
		t.Fatalf("store custom non appelé : %+v", spy)
	}

	// En cas d'erreur du store (ex. Redis indisponible), fail-open
	spy.err = errors.New("redis down")
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "spy@example.com", "password": pw})
}

func TestFlexibleConfig(t *testing.T) {
	// EmailAndPassword.Disabled coupe les routes mot de passe tout en laissant MagicLink actif
	customHTTP := &http.Client{Timeout: 3 * time.Second}
	e := newEnv(t, func(c *Config) {
		c.EmailAndPassword.Disabled = true
		c.EmailAndPassword.Argon2 = Argon2Config{Memory: 8 * 1024, Time: 1, Threads: 1}
		c.OAuth.HTTPClient = customHTTP
		c.MagicLink = MagicLinkConfig{AutoSignUp: true, Send: func(context.Context, MagicLinkPayload) error { return nil }}
	})
	if e.auth.httpClient != customHTTP {
		t.Fatal("OAuth.HTTPClient non utilisé")
	}
	if !strings.Contains(e.auth.dummyHash, "$m=8192,t=1,p=1$") {
		t.Fatalf("Argon2 custom non appliqué : %s", e.auth.dummyHash)
	}
	e.c.wantCode("EMAIL_PASSWORD_UNAVAILABLE", "POST", "/sign-up/email", map[string]string{"name": "x", "email": "a@example.com", "password": pw})
	e.c.wantCode("EMAIL_PASSWORD_UNAVAILABLE", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	e.c.wantCode("EMAIL_PASSWORD_UNAVAILABLE", "POST", "/request-password-reset", map[string]string{"email": "a@example.com"})
	e.c.wantCode("EMAIL_PASSWORD_UNAVAILABLE", "POST", "/reset-password", map[string]string{"token": "tok", "newPassword": pw})
	e.c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})

	// Paramètres Argon2 hors bornes rejetés au démarrage
	if _, err := New(Config{
		DB:               e.pool,
		IDKey:            []byte("test-id-key-16bytes!"),
		BaseURL:          "http://localhost",
		EmailAndPassword: EmailAndPasswordConfig{Argon2: Argon2Config{Memory: argonMaxMemory + 1}},
	}); err == nil {
		t.Fatal("Argon2 hors borne accepté")
	}
}
