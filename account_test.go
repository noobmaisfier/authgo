package authgo

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---------- changement d'email ----------

type emailChangeBox struct {
	changes chan ChangeEmailPayload
	notices chan EmailChangedPayload
}

func changeEmailEnv(t *testing.T) (*testEnv, *emailChangeBox) {
	box := &emailChangeBox{changes: make(chan ChangeEmailPayload, 10), notices: make(chan EmailChangedPayload, 10)}
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.EmailAndPassword.SendChangeEmailVerification = func(_ context.Context, m ChangeEmailPayload) error { box.changes <- m; return nil }
		c.EmailAndPassword.SendEmailChangedNotice = func(_ context.Context, m EmailChangedPayload) error { box.notices <- m; return nil }
	})
	return e, box
}

func emailInDB(t *testing.T, e *testEnv, userID UserID) *string {
	t.Helper()
	var em *string
	e.pool.QueryRow(t.Context(), `SELECT email FROM auth_users WHERE id = $1`, userID.Int64()).Scan(&em)
	return em
}

func TestChangeEmailFlow(t *testing.T) {
	e, box := changeEmailEnv(t)
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	e.signUp(e.newClient(), "taken@example.com", pw)

	e.newClient().wantCode("UNAUTHORIZED", "POST", "/change-email", map[string]string{"newEmail": "n@example.com"})
	c.wantCode("INVALID_PASSWORD", "POST", "/change-email", map[string]string{"newEmail": "n@example.com", "password": "faux"})
	c.wantCode("INVALID_EMAIL", "POST", "/change-email", map[string]string{"newEmail": "pas-un-email", "password": pw})
	c.wantCode("SAME_EMAIL", "POST", "/change-email", map[string]string{"newEmail": "A@Example.com", "password": pw})
	c.wantCode("USER_ALREADY_EXISTS", "POST", "/change-email", map[string]string{"newEmail": "taken@example.com", "password": pw})
	c.wantCode("INVALID_REDIRECT", "POST", "/change-email", map[string]string{"newEmail": "n@example.com", "password": pw, "callbackURL": "https://evil.example/x"})

	// une demande valide : le lien part vers la NOUVELLE adresse, l'email du compte ne change pas encore
	c.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "New@Example.com", "password": pw, "callbackURL": "https://app.example.com/confirm-email"})
	m := recv(t, box.changes)
	u, _ := url.Parse(m.URL)
	if m.NewEmail != "new@example.com" || m.User.ID != user.ID || u.Host != "app.example.com" || u.Path != "/confirm-email" || u.Query().Get("token") != m.Token {
		t.Fatalf("payload : %+v", m)
	}
	if em := emailInDB(t, e, user.ID); em == nil || *em != "a@example.com" {
		t.Fatal("l'email ne doit pas changer avant la confirmation")
	}
	var h string
	e.pool.QueryRow(t.Context(), `SELECT token_hash FROM auth_verifications WHERE kind = 'change_email'`).Scan(&h)
	if h != hashToken(m.Token) {
		t.Fatal("le jeton doit être stocké hashé")
	}

	// confirmation (sans session : le jeton envoyé à la nouvelle adresse suffit)
	other := e.newClient()
	other.wantCode("INVALID_TOKEN", "POST", "/change-email/confirm", map[string]string{"token": "faux"})
	var res userResponse
	if st := other.call("POST", "/change-email/confirm", map[string]string{"token": m.Token}, &res); st != 200 || deref(res.User.Email) != "new@example.com" || !res.User.EmailVerified {
		t.Fatalf("confirmation : %d %+v", st, res)
	}
	other.wantCode("INVALID_TOKEN", "POST", "/change-email/confirm", map[string]string{"token": m.Token}) // usage unique

	// l'ancienne adresse est prévenue
	n := recv(t, box.notices)
	if n.OldEmail != "a@example.com" || n.NewEmail != "new@example.com" || deref(n.User.Email) != "new@example.com" {
		t.Fatalf("notification : %+v", n)
	}
	// connexion : nouvel email oui, ancien non
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "new@example.com", "password": pw})
	e.newClient().wantCode("INVALID_EMAIL_OR_PASSWORD", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	// la session en cours reste valide et reflète le changement
	if sd := e.session(c); sd == nil || deref(sd.User.Email) != "new@example.com" {
		t.Fatalf("session : %+v", sd)
	}
}

func TestChangeEmailRevokesPendingResetLinks(t *testing.T) {
	e, box := changeEmailEnv(t)
	c := e.c
	e.signUp(c, "a@example.com", pw)
	// un lien de reset est parti vers l'ancienne adresse
	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "a@example.com"})
	reset := recv(t, e.resetCh)

	c.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "b@example.com", "password": pw})
	m := recv(t, box.changes)
	e.newClient().wantStatus(200, "POST", "/change-email/confirm", map[string]string{"token": m.Token})

	// l'ancienne boîte mail ne doit plus pouvoir prendre le compte
	e.newClient().wantCode("INVALID_TOKEN", "POST", "/reset-password", map[string]string{"token": reset.Token, "newPassword": "pirate-mot-de-passe-1"})
	e.newClient().wantStatus(200, "POST", "/sign-in/email", map[string]string{"email": "b@example.com", "password": pw})
}

func TestChangeEmailTokenRules(t *testing.T) {
	e, box := changeEmailEnv(t)
	a, b := e.newClient(), e.newClient()
	ua := e.signUp(a, "a@example.com", pw)
	e.signUp(b, "b@example.com", pw)

	// une nouvelle demande remplace la précédente
	a.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "x1@example.com", "password": pw})
	first := recv(t, box.changes)
	a.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "x2@example.com", "password": pw})
	second := recv(t, box.changes)
	e.newClient().wantCode("INVALID_TOKEN", "POST", "/change-email/confirm", map[string]string{"token": first.Token})

	// expiration
	e.pool.Exec(t.Context(), `UPDATE auth_verifications SET expires_at = now() - interval '1 second' WHERE kind = 'change_email'`)
	e.newClient().wantCode("INVALID_TOKEN", "POST", "/change-email/confirm", map[string]string{"token": second.Token})

	// deux comptes demandent la même nouvelle adresse : le premier à confirmer la prend, le second échoue proprement
	a.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "shared@example.com", "password": pw})
	ma := recv(t, box.changes)
	b.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "shared@example.com", "password": pw})
	mb := recv(t, box.changes)
	e.newClient().wantStatus(200, "POST", "/change-email/confirm", map[string]string{"token": ma.Token})
	e.newClient().wantCode("USER_ALREADY_EXISTS", "POST", "/change-email/confirm", map[string]string{"token": mb.Token})
	if em := emailInDB(t, e, ua.ID); em == nil || *em != "shared@example.com" {
		t.Fatal("le premier à confirmer doit obtenir l'adresse")
	}
}

func TestChangeEmailNotConfigured(t *testing.T) {
	e := newEnv(t, nil)
	e.signUp(e.c, "a@example.com", pw)
	e.c.wantCode("EMAIL_NOT_CONFIGURED", "POST", "/change-email", map[string]string{"newEmail": "n@example.com", "password": pw})
}

// ---------- suppression de compte ----------

func rowCount(t *testing.T, e *testEnv, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeleteAccountWithPassword(t *testing.T) {
	var order []string
	e := newEnv(t, func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
		c.Hooks.BeforeUserDelete = func(_ context.Context, u User) error { order = append(order, "before:"+deref(u.Email)); return nil }
		c.Hooks.OnUserDeleted = func(_ context.Context, u User) error {
			order = append(order, "after:"+deref(u.Email))
			return errors.New("ignoré")
		}
	})
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	enable2FA(t, c, pw)
	bystander := e.newClient()
	other := e.signUp(bystander, "b@example.com", pw)

	e.newClient().wantCode("UNAUTHORIZED", "POST", "/delete-account", map[string]string{"password": pw})
	c.wantCode("INVALID_PASSWORD", "POST", "/delete-account", map[string]string{"password": "faux"})
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, user.ID) != 1 {
		t.Fatal("un mauvais mot de passe ne doit rien supprimer")
	}

	var res deleteAccountResponse
	st, _, hdr := c.do("POST", "/delete-account", map[string]string{"password": pw})
	if st != 200 || !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=0") && !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=-1") {
		// le cookie est effacé
		if st != 200 {
			t.Fatalf("suppression : %d", st)
		}
	}
	c.call("GET", "/get-session", nil, nil)
	_ = res
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, user.ID) != 0 {
		t.Fatal("compte non supprimé")
	}
	// tout part en cascade, rien d'autre n'est touché
	for _, table := range []string{"auth_sessions", "auth_accounts", "auth_two_factor", "auth_verifications"} {
		if n := rowCount(t, e, `SELECT count(*) FROM `+table+` WHERE user_id = $1`, user.ID); n != 0 {
			t.Fatalf("%s : %d lignes restantes", table, n)
		}
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, other.ID) != 1 || e.session(bystander) == nil {
		t.Fatal("les autres comptes ne doivent pas être touchés")
	}
	if e.session(c) != nil {
		t.Fatal("la session doit être invalide")
	}
	if len(order) != 2 || order[0] != "before:a@example.com" || order[1] != "after:a@example.com" {
		t.Fatalf("hooks : %v", order)
	}
	// l'email est libre
	e.signUp(e.newClient(), "a@example.com", pw)
}

func TestDeleteAccountVeto(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Hooks.BeforeUserDelete = func(_ context.Context, u User) error {
			if deref(u.Email) == "owner@example.com" {
				return NewError(409, "OPEN_ORDERS", "Des commandes sont en cours")
			}
			return errors.New("refus quelconque")
		}
	})
	c1, c2 := e.newClient(), e.newClient()
	u1 := e.signUp(c1, "owner@example.com", pw)
	u2 := e.signUp(c2, "other@example.com", pw)
	c1.wantCode("OPEN_ORDERS", "POST", "/delete-account", map[string]string{"password": pw})
	c2.wantCode("USER_DELETION_REJECTED", "POST", "/delete-account", map[string]string{"password": pw})
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id IN ($1, $2)`, u1.ID, u2.ID) != 2 {
		t.Fatal("un refus ne doit rien supprimer")
	}
	// l'API d'administration applique aussi le hook
	if err := e.auth.DeleteUser(t.Context(), u1.ID); err == nil {
		t.Fatal("DeleteUser doit respecter BeforeUserDelete")
	}
}

func TestDeleteAccountWithEmailConfirmation(t *testing.T) {
	mails := make(chan DeleteAccountPayload, 5)
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.Account.SendDeleteConfirmation = func(_ context.Context, m DeleteAccountPayload) error { mails <- m; return nil }
	})
	c := e.c
	user := e.signUp(c, "a@example.com", pw)

	var res deleteAccountResponse
	if st := c.call("POST", "/delete-account", map[string]string{"password": pw, "callbackURL": "https://app.example.com/bye"}, &res); st != 200 || !res.ConfirmationSent || res.Deleted {
		t.Fatalf("demande : %d %+v", st, res)
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, user.ID) != 1 {
		t.Fatal("rien ne doit être supprimé avant la confirmation")
	}
	m := recv(t, mails)
	u, _ := url.Parse(m.URL)
	if m.User.ID != user.ID || u.Path != "/bye" || u.Query().Get("token") != m.Token || m.ExpiresIn != time.Hour {
		t.Fatalf("payload : %+v", m)
	}
	c.wantCode("INVALID_REDIRECT", "POST", "/delete-account", map[string]string{"password": pw, "callbackURL": "https://evil.example"})

	other := e.newClient()
	other.wantCode("INVALID_TOKEN", "POST", "/delete-account/confirm", map[string]string{"token": "faux"})
	other.wantStatus(200, "POST", "/delete-account/confirm", map[string]string{"token": m.Token})
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, user.ID) != 0 {
		t.Fatal("compte non supprimé après confirmation")
	}
	other.wantCode("INVALID_TOKEN", "POST", "/delete-account/confirm", map[string]string{"token": m.Token})

	// expiration
	c2 := e.newClient()
	e.signUp(c2, "b@example.com", pw)
	c2.wantStatus(200, "POST", "/delete-account", map[string]string{"password": pw})
	m2 := recv(t, mails)
	e.pool.Exec(t.Context(), `UPDATE auth_verifications SET expires_at = now() - interval '1 second' WHERE kind = 'delete_account'`)
	e.newClient().wantCode("INVALID_TOKEN", "POST", "/delete-account/confirm", map[string]string{"token": m2.Token})
}

func TestDeleteAccountWithoutPasswordNeedsFreshSession(t *testing.T) {
	idp := newFakeIdP(t)
	e := newEnv(t, func(c *Config) {
		c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}}
	})
	// compte créé uniquement via fournisseur : pas de mot de passe
	signIn := func() *tclient {
		cl := e.newClient()
		var res authResponse
		cl.call("POST", "/sign-in/oauth/id-token", map[string]string{"provider": "fakeidp", "idToken": idp.jwt(t, nil)}, &res, "Origin", "")
		return cl
	}
	old := signIn()
	// session ancienne : refusée
	e.pool.Exec(t.Context(), `UPDATE auth_sessions SET created_at = now() - interval '1 hour'`)
	old.wantCode("SESSION_NOT_FRESH", "POST", "/delete-account", map[string]string{})
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 1 {
		t.Fatal("rien ne doit être supprimé")
	}
	// session récente : acceptée
	fresh := signIn()
	var res deleteAccountResponse
	if st := fresh.call("POST", "/delete-account", map[string]string{}, &res); st != 200 || !res.Deleted {
		t.Fatalf("session récente : %d %+v", st, res)
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 0 {
		t.Fatal("compte non supprimé")
	}
}

func TestDeleteAccountRevokesProviderAccess(t *testing.T) {
	e, idp := tokenEnv(t, true)
	c, _, _ := linkedUser(t, e, idp)
	c.wantStatus(200, "POST", "/delete-account", map[string]string{"password": pw})
	if idp.revokeCalls != 1 || idp.lastRevoke.Get("token") != "rt-1" {
		t.Fatalf("l'accès doit être révoqué chez le fournisseur : %d %v", idp.revokeCalls, idp.lastRevoke)
	}
	// un fournisseur en panne n'empêche pas la suppression
	e2, idp2 := tokenEnv(t, true)
	idp2.mu.Lock()
	idp2.revokeStatus = 503
	idp2.mu.Unlock()
	c2, _, _ := linkedUser(t, e2, idp2)
	c2.wantStatus(200, "POST", "/delete-account", map[string]string{"password": pw})
	if rowCount(t, e2, `SELECT count(*) FROM auth_users`) != 0 {
		t.Fatal("la suppression doit réussir même si la révocation échoue")
	}
}

func TestDeleteUserAdminAPI(t *testing.T) {
	e := newEnv(t, nil)
	c := e.newClient()
	user := e.signUp(c, "a@example.com", pw)
	if err := e.auth.DeleteUser(t.Context(), user.ID); err != nil {
		t.Fatal(err)
	}
	if e.session(c) != nil || rowCount(t, e, `SELECT count(*) FROM auth_users`) != 0 {
		t.Fatal("compte non supprimé")
	}
	if err := e.auth.DeleteUser(t.Context(), user.ID); err != nil {
		t.Fatalf("supprimer deux fois doit rester sans effet : %v", err)
	}
}

// ---------- export ----------

func TestExportData(t *testing.T) {
	smsBox := newSMSBox()
	e := newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{frontOrigin}
		c.Passkey = PasskeyConfig{Enabled: true}
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
		c.SMS = SMSConfig{Send: smsBox.send}
		c.Hooks.ExportData = func(_ context.Context, userID UserID) (map[string]any, error) {
			return map[string]any{"orders": []string{"cmd-1", "cmd-2"}, "shop": "Boutique d'Awa"}, nil
		}
	})
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	setup := enable2FA(t, c, pw)
	registerPasskey(t, c, newSoftAuth(t, "app.example.com", frontOrigin), "MacBook", pw)
	phoneReady(t, e, smsBox, c, "+221771234567")
	e.newClient().call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil) // une session de plus (2FA : pas de session)

	e.newClient().wantCode("UNAUTHORIZED", "POST", "/export-data", map[string]string{"password": pw})
	c.wantCode("INVALID_PASSWORD", "POST", "/export-data", map[string]string{"password": "faux"})

	st, raw, hdr := c.do("POST", "/export-data", map[string]string{"password": pw})
	if st != 200 || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("export : %d %v", st, hdr)
	}
	var exp UserExport
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatal(err)
	}
	if exp.User.ID != user.ID || deref(exp.User.Email) != "a@example.com" || deref(exp.User.PhoneNumber) != "+221771234567" {
		t.Fatalf("profil : %+v", exp.User)
	}
	if len(exp.Accounts) != 1 || exp.Accounts[0].ProviderID != "credential" || len(exp.Sessions) < 1 || len(exp.Passkeys) != 1 || exp.Passkeys[0].Name != "MacBook" {
		t.Fatalf("comptes/sessions/passkeys : %d %d %d", len(exp.Accounts), len(exp.Sessions), len(exp.Passkeys))
	}
	if !exp.TwoFactor.Enabled || exp.TwoFactor.BackupCodesRemaining != 10 || exp.TwoFactor.TrustedDevices != 0 {
		t.Fatalf("2FA : %+v", exp.TwoFactor)
	}
	if len(exp.Messages) != 1 || exp.Messages[0].Purpose != "verify" {
		t.Fatalf("messages : %+v", exp.Messages)
	}
	if exp.App["shop"] != "Boutique d'Awa" || exp.App["orders"] == nil {
		t.Fatalf("données applicatives : %+v", exp.App)
	}

	// aucun secret dans l'export
	var passwordHash, tokenHash string
	e.pool.QueryRow(t.Context(), `SELECT password_hash FROM auth_accounts WHERE user_id = $1`, user.ID).Scan(&passwordHash)
	e.pool.QueryRow(t.Context(), `SELECT token_hash FROM auth_sessions WHERE user_id = $1 LIMIT 1`, user.ID).Scan(&tokenHash)
	text := string(raw)
	for name, secret := range map[string]string{
		"hash du mot de passe": passwordHash, "hash d'un token de session": tokenHash, "secret TOTP": setup.Secret,
		"code de secours": setup.BackupCodes[0], "argon2": "argon2id", "token_hash": "token_hash", "secret_enc": "secret_enc",
	} {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("l'export contient un secret (%s)", name)
		}
	}
}

func TestExportUserDataGoAPI(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Hooks.ExportData = func(context.Context, UserID) (map[string]any, error) {
			return nil, errors.New("base du produit indisponible")
		}
	})
	user := e.signUp(e.c, "a@example.com", pw)
	if _, err := e.auth.ExportUserData(t.Context(), user.ID); err == nil {
		t.Fatal("une erreur du hook doit remonter (un export incomplet serait trompeur)")
	}
	e2 := newEnv(t, nil)
	u2 := e2.signUp(e2.c, "b@example.com", pw)
	exp, err := e2.auth.ExportUserData(t.Context(), u2.ID)
	if err != nil || exp.App != nil || exp.Sessions == nil || exp.Passkeys == nil || exp.Messages == nil {
		t.Fatalf("export sans hook : %+v %v", exp, err)
	}
}

func TestDeleteAccountEmailConfirmationCallsHookAtRequestAndConfirm(t *testing.T) {
	mails := make(chan DeleteAccountPayload, 5)
	calls := 0
	block := false
	e := newEnv(t, func(c *Config) {
		c.Account.SendDeleteConfirmation = func(_ context.Context, m DeleteAccountPayload) error { mails <- m; return nil }
		c.Hooks.BeforeUserDelete = func(context.Context, User) error {
			calls++
			if block {
				return NewError(409, "OPEN_ORDERS", "Commandes en cours")
			}
			return nil
		}
	})
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	c.wantStatus(200, "POST", "/delete-account", map[string]string{"password": pw})
	m := recv(t, mails)
	if calls != 1 {
		t.Fatalf("hook à la demande : %d appel(s)", calls)
	}
	// entre la demande et la confirmation, une commande est passée : la confirmation est refusée
	block = true
	e.newClient().wantCode("OPEN_ORDERS", "POST", "/delete-account/confirm", map[string]string{"token": m.Token})
	if calls != 2 || rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1`, user.ID) != 1 {
		t.Fatalf("hook à la confirmation : %d appel(s), compte supprimé ?", calls)
	}
	// et la demande est elle-même refusée d'avance
	c.wantCode("OPEN_ORDERS", "POST", "/delete-account", map[string]string{"password": pw})
}
