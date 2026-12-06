package authgo

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func magicEnv(t *testing.T, mutate func(*Config)) (*testEnv, chan MagicLinkPayload) {
	links := make(chan MagicLinkPayload, 10)
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.MagicLink.Send = func(_ context.Context, m MagicLinkPayload) error { links <- m; return nil }
		if mutate != nil {
			mutate(c)
		}
	})
	return e, links
}

func noMail[T any](t *testing.T, ch chan T, what string) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("aucun envoi attendu (%s), reçu %+v", what, m)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestMagicLinkSignIn(t *testing.T) {
	e, links := magicEnv(t, nil)
	user := e.signUp(e.newClient(), "a@example.com", pw)
	e.pool.Exec(t.Context(), `UPDATE auth_users SET email_verified = true WHERE id = $1`, user.ID)

	c := e.newClient()
	c.wantCode("INVALID_EMAIL", "POST", "/sign-in/magic-link", map[string]string{"email": "pas-un-email"})
	c.wantCode("INVALID_REDIRECT", "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com", "callbackURL": "https://evil.example"})
	c.wantCode("INVALID_NAME", "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com", "name": strings.Repeat("x", 101)})

	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "A@Example.com", "callbackURL": "https://app.example.com/ml"})
	m := recv(t, links)
	u, _ := url.Parse(m.URL)
	if m.Email != "a@example.com" || m.NewUser || m.ExpiresIn != 15*time.Minute || u.Host != "app.example.com" || u.Path != "/ml" || u.Query().Get("token") != m.Token {
		t.Fatalf("payload : %+v", m)
	}
	var h string
	e.pool.QueryRow(t.Context(), `SELECT token_hash FROM auth_magic_links WHERE email = 'a@example.com'`).Scan(&h)
	if h != hashToken(m.Token) {
		t.Fatal("le jeton doit être stocké hashé")
	}

	// la vérification (appelée par ta page front) ouvre la session
	c.wantCode("INVALID_TOKEN", "POST", "/magic-link/verify", map[string]string{"token": "faux"})
	var res authResponse
	if st := c.call("POST", "/magic-link/verify", map[string]string{"token": m.Token}, &res); st != 200 || res.User.ID != user.ID || res.IsNewUser {
		t.Fatalf("verify : %d %+v", st, res)
	}
	if sd := e.session(c); sd == nil || sd.User.ID != user.ID {
		t.Fatal("session attendue")
	}
	c.wantCode("INVALID_TOKEN", "POST", "/magic-link/verify", map[string]string{"token": m.Token}) // usage unique

	// email déjà vérifié : le mot de passe d'origine n'est pas touché (le lien n'enlève rien à un compte légitime)
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
}

func TestMagicLinkBearerClient(t *testing.T) {
	e, links := magicEnv(t, nil)
	e.signUp(e.newClient(), "a@example.com", pw)
	app := e.newClient()
	app.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	m := recv(t, links)
	var res authResponse
	st := app.call("POST", "/magic-link/verify", map[string]string{"token": m.Token}, &res, "X-Auth-Bearer", "1", "Origin", "")
	if st != 200 || res.Token == nil {
		t.Fatalf("un client mobile reçoit le jeton de session : %d %+v", st, res)
	}
}

func TestMagicLinkUnknownEmailGetsNothing(t *testing.T) {
	e, links := magicEnv(t, nil)
	c := e.newClient()
	// même réponse qu'un email connu (pas d'énumération), mais rien n'est envoyé ni stocké
	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "inconnu@example.com"})
	noMail(t, links, "email inconnu sans AutoSignUp")
	if rowCount(t, e, `SELECT count(*) FROM auth_magic_links`) != 0 {
		t.Fatal("aucun lien ne doit être créé")
	}
	e2 := newEnv(t, nil)
	e2.newClient().wantCode("MAGIC_LINK_UNAVAILABLE", "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	e2.newClient().wantCode("MAGIC_LINK_UNAVAILABLE", "POST", "/magic-link/verify", map[string]string{"token": "x"}) // jeton invalide : même réponse neutre
}

func TestMagicLinkCooldownAndReplacement(t *testing.T) {
	e, links := magicEnv(t, nil)
	e.signUp(e.newClient(), "a@example.com", pw)
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	first := recv(t, links)
	// 2e demande dans le délai minimal (30 s) : acceptée en apparence, rien n'est envoyé
	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	noMail(t, links, "délai minimal")
	c.wantStatus(200, "POST", "/magic-link/verify", map[string]string{"token": first.Token})

	// délai écoulé : un nouvel envoi remplace le précédent
	e2, links2 := magicEnv(t, func(c *Config) { c.MagicLink.Cooldown = time.Millisecond })
	e2.signUp(e2.newClient(), "b@example.com", pw)
	c2 := e2.newClient()
	c2.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "b@example.com"})
	old := recv(t, links2)
	time.Sleep(20 * time.Millisecond)
	c2.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "b@example.com"})
	fresh := recv(t, links2)
	c2.wantCode("INVALID_TOKEN", "POST", "/magic-link/verify", map[string]string{"token": old.Token})
	c2.wantStatus(200, "POST", "/magic-link/verify", map[string]string{"token": fresh.Token})

	// expiration
	e2.pool.Exec(t.Context(), `DELETE FROM auth_magic_links`)
	time.Sleep(20 * time.Millisecond)
	e2.newClient().wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "b@example.com"})
	exp := recv(t, links2)
	e2.pool.Exec(t.Context(), `UPDATE auth_magic_links SET expires_at = now() - interval '1 second'`)
	e2.newClient().wantCode("INVALID_TOKEN", "POST", "/magic-link/verify", map[string]string{"token": exp.Token})
}

func TestMagicLinkAutoSignUp(t *testing.T) {
	var drafts []UserDraft
	var created []string
	e, links := magicEnv(t, func(c *Config) {
		c.MagicLink.AutoSignUp = true
		c.Hooks.BeforeUserCreate = func(_ context.Context, d UserDraft) error {
			drafts = append(drafts, d)
			if strings.HasSuffix(d.Email, "@spam.example") {
				return NewError(403, "DOMAIN_NOT_ALLOWED", "Domaine interdit")
			}
			return nil
		}
		c.Hooks.OnUserCreated = func(_ context.Context, u User) error { created = append(created, deref(u.Email)); return nil }
	})
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "new@example.com", "name": "Awa Diop"})
	m := recv(t, links)
	if !m.NewUser {
		t.Fatal("NewUser attendu pour une adresse sans compte")
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 0 {
		t.Fatal("le compte n'est créé qu'à la vérification")
	}
	var res authResponse
	if st := c.call("POST", "/magic-link/verify", map[string]string{"token": m.Token}, &res); st != 200 || !res.IsNewUser {
		t.Fatalf("verify : %d %+v", st, res)
	}
	if deref(res.User.Email) != "new@example.com" || !res.User.EmailVerified || res.User.Name != "Awa Diop" {
		t.Fatalf("compte créé : %+v", res.User)
	}
	if len(drafts) != 1 || drafts[0].Method != "magic-link" || drafts[0].Email != "new@example.com" || len(created) != 1 {
		t.Fatalf("hooks : %+v %v", drafts, created)
	}

	// sans nom : la partie locale de l'adresse ; un nouvel envoi pour un compte existant : NewUser faux
	c2 := e.newClient()
	c2.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "bob@example.com"})
	m2 := recv(t, links)
	var r2 authResponse
	c2.call("POST", "/magic-link/verify", map[string]string{"token": m2.Token}, &r2)
	if r2.User.Name != "bob" {
		t.Fatalf("nom par défaut : %q", r2.User.Name)
	}
	e.newClient().wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "new@example.com"})
	if m3 := recv(t, links); m3.NewUser {
		t.Fatal("le compte existe déjà")
	}

	// un hook peut refuser la création
	c4 := e.newClient()
	c4.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "bot@spam.example"})
	m4 := recv(t, links)
	c4.wantCode("DOMAIN_NOT_ALLOWED", "POST", "/magic-link/verify", map[string]string{"token": m4.Token})
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE email = 'bot@spam.example'`) != 0 {
		t.Fatal("création refusée")
	}
}

func TestMagicLinkNeutralizesSquattedAccount(t *testing.T) {
	e, links := magicEnv(t, nil)
	// un attaquant s'inscrit avec l'email de la victime (jamais vérifié) et garde une session
	attacker := e.newClient()
	victim := e.signUp(attacker, "victim@example.com", pw)
	if e.session(attacker) == nil {
		t.Fatal("session de l'attaquant attendue")
	}
	// la vraie propriétaire se connecte avec un lien reçu dans SA boîte mail
	owner := e.newClient()
	owner.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "victim@example.com"})
	m := recv(t, links)
	var res authResponse
	if st := owner.call("POST", "/magic-link/verify", map[string]string{"token": m.Token}, &res); st != 200 || res.User.ID != victim.ID || !res.User.EmailVerified {
		t.Fatalf("verify : %d %+v", st, res)
	}
	if e.session(attacker) != nil {
		t.Fatal("la session de l'attaquant doit être révoquée")
	}
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "victim@example.com", "password": pw})
}

func TestMagicLinkWithTwoFactor(t *testing.T) {
	e, links := magicEnv(t, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	c := e.newClient()
	e.signUp(c, "a@example.com", pw)
	setup := enable2FA(t, c, pw)

	l := e.newClient()
	l.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	m := recv(t, links)
	var raw map[string]any
	l.call("POST", "/magic-link/verify", map[string]string{"token": m.Token}, &raw)
	if raw["twoFactorRequired"] != true || raw["user"] != nil || e.session(l) != nil {
		t.Fatalf("le lien ne contourne pas la 2FA : %v", raw)
	}
	if st := l.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0)}, nil); st != 200 || e.session(l) == nil {
		t.Fatalf("2FA : %d", st)
	}
}

func TestMagicLinkCountsAsLoginMethod(t *testing.T) {
	idp := newFakeIdP(t)
	setup := func(magic bool) (*testEnv, *tclient, AccountID) {
		e := newEnv(t, func(c *Config) {
			c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
			if magic {
				c.MagicLink.Send = func(context.Context, MagicLinkPayload) error { return nil }
			}
		})
		cl := e.newClient()
		cl.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, nil)
		var accounts []Account
		cl.call("GET", "/list-accounts", nil, &accounts)
		return e, cl, accounts[0].ID
	}
	// compte créé par un fournisseur, avec un email : sans lien magique, c'est sa seule méthode ; avec, il peut la retirer
	_, cl, id := setup(false)
	cl.wantCode("ACCOUNT_NOT_UNLINKABLE", "POST", "/unlink-account", map[string]string{"id": id.String()})
	_, cl2, id2 := setup(true)
	cl2.wantStatus(200, "POST", "/unlink-account", map[string]string{"id": id2.String()})
}

func TestMagicLinkRemovesPasswordOfNeverVerifiedAccount(t *testing.T) {
	// compte inscrit avec mot de passe mais dont l'email n'a jamais été vérifié : le lien reste utilisable par le
	// propriétaire de la boîte mail, mais le mot de passe (qui a pu être posé par un tiers) est retiré.
	e, links := magicEnv(t, nil)
	e.signUp(e.newClient(), "a@example.com", pw)
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/magic-link", map[string]string{"email": "a@example.com"})
	m := recv(t, links)
	c.wantStatus(200, "POST", "/magic-link/verify", map[string]string{"token": m.Token})
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	// elle peut en redéfinir un par la réinitialisation de mot de passe (le lien prouve la propriété de l'email)
	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "a@example.com"})
	reset := recv(t, e.resetCh)
	e.newClient().wantStatus(200, "POST", "/reset-password", map[string]string{"token": reset.Token, "newPassword": "un-nouveau-mot-de-passe"})
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": "un-nouveau-mot-de-passe"})
}

func TestResetPasswordGivesAPasswordToAccountsWithoutOne(t *testing.T) {
	// compte créé par un fournisseur (aucun mot de passe) : la réinitialisation lui en donne un
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) { c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}} })
	var res authResponse
	oauthUser := e.newClient()
	oauthUser.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res, "Origin", "")
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "new@example.com", "password": pw})

	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "new@example.com"})
	reset := recv(t, e.resetCh)
	e.newClient().wantStatus(200, "POST", "/reset-password", map[string]string{"token": reset.Token, "newPassword": pw})
	var in authResponse
	if st := e.newClient().call("POST", "/sign-in/email", map[string]string{"email": "new@example.com", "password": pw}, &in); st != 200 || in.User.ID != res.User.ID {
		t.Fatalf("connexion avec le mot de passe créé : %d %+v", st, in)
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND provider_id = 'credential'`, res.User.ID) != 1 ||
		rowCount(t, e, `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND provider_id = 'fakeidp'`, res.User.ID) != 1 {
		t.Fatal("le compte fournisseur reste, et un seul compte mot de passe est créé")
	}
	// un 2e reset met à jour le même compte (pas de doublon)
	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "new@example.com"})
	r2 := recv(t, e.resetCh)
	e.newClient().wantStatus(200, "POST", "/reset-password", map[string]string{"token": r2.Token, "newPassword": "encore-un-autre-mot-de-passe"})
	if rowCount(t, e, `SELECT count(*) FROM auth_accounts WHERE user_id = $1 AND provider_id = 'credential'`, res.User.ID) != 1 {
		t.Fatal("pas de doublon de compte mot de passe")
	}
}
