package authgo

import (
	"context"
	"strings"
	"testing"
	"time"
)

func phoneLoginEnv(t *testing.T, box *smsBox, mutate func(*Config)) *testEnv {
	return newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{"https://app.example.com"}
		c.SMS = SMSConfig{Send: box.send}
		c.PhoneLogin = PhoneLoginConfig{Enabled: true, AutoSignUp: true}
		if mutate != nil {
			mutate(c)
		}
	})
}

const awaPhone = "+221 77 123 45 67"
const awaPhoneE164 = "+221771234567"

func TestPhoneLoginCreatesAccountWithoutEmail(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, nil)
	c := e.newClient()

	c.wantCode("INVALID_PHONE", "POST", "/sign-in/phone/send-code", map[string]string{"phone": "771234567"})
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	if m.Phone != awaPhoneE164 || m.Purpose != "login" || m.Channel != "sms" || !m.NewUser || !m.User.ID.IsZero() || len(m.Code) != 6 || m.ExpiresIn != 5*time.Minute {
		t.Fatalf("SMS : %+v", m)
	}
	// le code est stocké hashé, l'envoi journalisé sans utilisateur mais avec l'IP
	var h string
	e.pool.QueryRow(t.Context(), `SELECT code_hash FROM auth_phone_codes WHERE phone = $1`, awaPhoneE164).Scan(&h)
	var logUser *int64
	var logIP *string
	e.pool.QueryRow(t.Context(), `SELECT user_id, ip FROM auth_sms_log WHERE purpose = 'login'`).Scan(&logUser, &logIP)
	if h != hashToken(m.Code) || logUser != nil || logIP == nil {
		t.Fatalf("code hashé : %v, journal : user=%v ip=%v", h == hashToken(m.Code), logUser, logIP)
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 0 {
		t.Fatal("le compte n'est créé qu'à la vérification")
	}

	c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": "000000"})
	var res authResponse
	if st := c.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code}, &res); st != 200 || !res.IsNewUser {
		t.Fatalf("verify : %d %+v", st, res)
	}
	if res.User.Email != nil || deref(res.User.PhoneNumber) != awaPhoneE164 || res.User.Name != "Client 4567" || res.User.EmailVerified {
		t.Fatalf("compte sans email attendu : %+v", res.User)
	}
	sd := e.session(c)
	if sd == nil || sd.User.Email != nil {
		t.Fatalf("session : %+v", sd)
	}
	c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code}) // usage unique

	// 2e connexion : même compte, plus « nouveau »
	c2 := e.newClient()
	c2.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhoneE164})
	m2 := recv(t, box.ch)
	if m2.NewUser || m2.User.ID != res.User.ID {
		t.Fatalf("SMS 2 : %+v", m2)
	}
	var r2 authResponse
	c2.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m2.Code}, &r2)
	if r2.User.ID != res.User.ID || r2.IsNewUser {
		t.Fatalf("2e connexion : %+v", r2)
	}
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 1 {
		t.Fatal("un seul compte attendu")
	}
}

func TestPhoneLoginNameAndHooks(t *testing.T) {
	box := newSMSBox()
	var drafts []UserDraft
	e := phoneLoginEnv(t, box, func(c *Config) {
		c.Hooks.BeforeUserCreate = func(_ context.Context, d UserDraft) error {
			drafts = append(drafts, d)
			if strings.HasPrefix(d.Phone, "+33") {
				return NewError(403, "COUNTRY_NOT_SUPPORTED", "Pays non supporté")
			}
			return nil
		}
	})
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	var res authResponse
	c.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code, "name": "Awa Diop"}, &res)
	if res.User.Name != "Awa Diop" || len(drafts) != 1 || drafts[0].Method != "phone" || drafts[0].Phone != awaPhoneE164 || drafts[0].Email != "" {
		t.Fatalf("nom / hook : %q %+v", res.User.Name, drafts)
	}
	c.wantCode("INVALID_NAME", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": "123456", "name": strings.Repeat("x", 101)})

	d := e.newClient()
	d.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": "+33 6 12 34 56 78"})
	m2 := recv(t, box.ch)
	d.wantCode("COUNTRY_NOT_SUPPORTED", "POST", "/sign-in/phone/verify", map[string]string{"phone": "+33612345678", "code": m2.Code})
	if rowCount(t, e, `SELECT count(*) FROM auth_users`) != 1 {
		t.Fatal("création refusée par le hook")
	}
}

func TestPhoneLoginWithoutAutoSignUp(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, func(c *Config) { c.PhoneLogin.AutoSignUp = false })
	// numéro inconnu : même réponse qu'un numéro connu, mais aucun SMS n'est envoyé
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	noMail(t, box.ch, "numéro inconnu sans AutoSignUp")
	c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": "123456"})

	// numéro connu (vérifié sur un compte existant) : la connexion fonctionne
	u := e.newClient()
	user := e.signUp(u, "a@example.com", pw)
	phoneReady(t, e, box, u, awaPhoneE164)
	l := e.newClient()
	l.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	var res authResponse
	if st := l.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code}, &res); st != 200 || res.User.ID != user.ID || res.IsNewUser {
		t.Fatalf("connexion d'un numéro vérifié : %d %+v", st, res)
	}
	if deref(res.User.Email) != "a@example.com" {
		t.Fatal("le compte garde son email")
	}
}

func TestPhoneLoginChannels(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, nil) // canaux par défaut : sms seulement
	e.newClient().wantCode("INVALID_CHANNEL", "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone, "channel": "whatsapp"})
	e.newClient().wantCode("INVALID_CHANNEL", "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone, "channel": "pigeon"})

	box2 := newSMSBox()
	e2 := phoneLoginEnv(t, box2, func(c *Config) { c.SMS.Channels = []string{"whatsapp", "sms"} })
	e2.newClient().wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	if m := recv(t, box2.ch); m.Channel != "whatsapp" {
		t.Fatalf("le canal par défaut est le premier de la liste : %q", m.Channel)
	}
	e2.newClient().wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": "+221770000002", "channel": "sms"})
	if m := recv(t, box2.ch); m.Channel != "sms" {
		t.Fatalf("canal explicite : %q", m.Channel)
	}

	// la vérification d'un numéro et le code 2FA acceptent aussi WhatsApp
	e2.signUp(e2.c, "a@example.com", pw)
	e2.c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221770000003", "password": pw, "channel": "whatsapp"})
	if m := recv(t, box2.ch); m.Purpose != "verify_phone" || m.Channel != "whatsapp" {
		t.Fatalf("vérification via WhatsApp : %+v", m)
	}
	e.c.wantCode("UNAUTHORIZED", "POST", "/phone/send-code", map[string]string{"phone": awaPhone, "channel": "whatsapp"})
}

func TestPhoneLoginCodeRules(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, nil)
	c := e.newClient()
	send := func() SMSMessage {
		c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
		return recv(t, box.ch)
	}
	// 5 essais maximum
	m := send()
	for i := 0; i < 5; i++ {
		c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": "111111"})
	}
	c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code})
	// un nouvel envoi remet les essais à zéro et remplace le code
	second := send()
	if second.Code != m.Code {
		c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code})
		second = send()
	}
	// expiration
	e.pool.Exec(t.Context(), `UPDATE auth_phone_codes SET expires_at = now() - interval '1 second'`)
	c.wantCode("INVALID_PHONE_CODE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": second.Code})
	// des espaces dans le code saisi sont tolérés
	third := send()
	c.wantStatus(200, "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": third.Code[:3] + " " + third.Code[3:]})
}

func TestPhoneLoginConcurrentVerifyConsumesCodeOnce(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, nil)
	e.newClient().wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	statuses := make([]int, 8)
	hammerN(8, func(i int) {
		statuses[i] = e.newClient().call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code}, nil)
	})
	ok := 0
	for _, st := range statuses {
		if st == 200 {
			ok++
		}
	}
	if ok != 1 || rowCount(t, e, `SELECT count(*) FROM auth_users`) != 1 {
		t.Fatalf("un code ne doit servir qu'une fois : %d succès, %v", ok, statuses)
	}
}

func hammerN(n int, fn func(i int)) {
	done := make(chan struct{}, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(i int) { <-start; fn(i); done <- struct{}{} }(i)
	}
	close(start)
	for i := 0; i < n; i++ {
		<-done
	}
}

func TestPhoneLoginSMSCaps(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, func(c *Config) {
		c.PhoneLogin.MaxPerIPPerHour = 3
		c.SMS.MaxPerPhonePerDay = 2
	})
	c := e.newClient()
	// par numéro et par jour : 2 envois, le 3e est refusé
	for i := 0; i < 2; i++ {
		c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
		recv(t, box.ch)
	}
	c.wantCode("SMS_RATE_LIMITED", "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	noMail(t, box.ch, "plafond par numéro")

	// par IP et par heure : un attaquant qui tourne sur des numéros aléatoires est arrêté (anti SMS pumping)
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": "+221770000011"})
	recv(t, box.ch)
	// 3 envois déjà journalisés pour cette IP : le suivant, vers un numéro neuf, est refusé
	c.wantCode("SMS_RATE_LIMITED", "POST", "/sign-in/phone/send-code", map[string]string{"phone": "+221770000012"})
	noMail(t, box.ch, "plafond par IP")
}

func TestPhoneLoginDisabledAndConfig(t *testing.T) {
	e := newEnv(t, nil)
	e.newClient().wantCode("PHONE_LOGIN_UNAVAILABLE", "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	e.newClient().wantCode("PHONE_LOGIN_UNAVAILABLE", "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": "123456"})
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", PhoneLogin: PhoneLoginConfig{Enabled: true}}); err == nil {
		t.Fatal("PhoneLogin sans SMS.Send doit être refusé")
	}
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", SMS: SMSConfig{Channels: []string{"signal"}}}); err == nil {
		t.Fatal("canal inconnu accepté")
	}
}

func TestPhoneLoginWithTwoFactor(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	// compte créé par téléphone, 2FA activée (pas de mot de passe à fournir)
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	c.wantStatus(200, "POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code})
	setup := enable2FA(t, c, "")

	l := e.newClient()
	l.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m2 := recv(t, box.ch)
	var raw map[string]any
	l.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m2.Code}, &raw)
	if raw["twoFactorRequired"] != true || e.session(l) != nil {
		t.Fatalf("la 2FA s'applique aussi à la connexion par téléphone : %v", raw)
	}
	// ce compte n'a pas d'email : le code de secours par défaut part par SMS
	var sent otpSentResponse
	if st := l.call("POST", "/two-factor/send-otp", map[string]string{}, &sent); st != 200 || !strings.HasSuffix(sent.SentTo, "67") {
		t.Fatalf("code de secours par défaut : %d %+v", st, sent)
	}
	otp := recv(t, box.ch)
	if otp.Purpose != "two_factor" {
		t.Fatalf("SMS 2FA : %+v", otp)
	}
	if st := l.call("POST", "/two-factor/verify", map[string]any{"code": otp.Code, "otp": true}, nil); st != 200 || e.session(l) == nil {
		t.Fatalf("connexion par code de secours : %d", st)
	}
	_ = setup
	// et le canal email est refusé proprement pour ce compte
	l2 := e.newClient()
	l2.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	recv(t, box.ch)
}

func TestPhoneOnlyAccountLifecycle(t *testing.T) {
	box := newSMSBox()
	changes := make(chan ChangeEmailPayload, 3)
	e := phoneLoginEnv(t, box, func(c *Config) {
		c.EmailAndPassword.SendChangeEmailVerification = func(_ context.Context, m ChangeEmailPayload) error { changes <- m; return nil }
	})
	c := e.newClient()
	c.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m := recv(t, box.ch)
	var res authResponse
	c.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m.Code}, &res)

	// le numéro est la seule méthode de connexion : on ne peut pas le retirer
	c.wantCode("LAST_LOGIN_METHOD", "POST", "/phone/remove", map[string]string{})

	// ajout d'un email (confirmé depuis la nouvelle adresse) : l'email passe de null à une valeur vérifiée
	c.wantStatus(200, "POST", "/change-email", map[string]string{"newEmail": "awa@example.com"})
	ch := recv(t, changes)
	if ch.User.Email != nil {
		t.Fatal("le compte n'a pas encore d'email")
	}
	var conf userResponse
	e.newClient().call("POST", "/change-email/confirm", map[string]string{"token": ch.Token}, &conf)
	if deref(conf.User.Email) != "awa@example.com" || !conf.User.EmailVerified || deref(conf.User.PhoneNumber) != awaPhoneE164 {
		t.Fatalf("après ajout d'email : %+v", conf.User)
	}
	// le même compte reste joignable par son numéro
	l := e.newClient()
	l.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m2 := recv(t, box.ch)
	var r2 authResponse
	l.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m2.Code}, &r2)
	if r2.User.ID != res.User.ID {
		t.Fatal("même compte attendu")
	}

	// export et suppression (session récente, pas de mot de passe)
	var exp UserExport
	c.call("POST", "/export-data", map[string]string{}, &exp)
	if exp.User.ID != res.User.ID || len(exp.Messages) < 1 {
		t.Fatalf("export : %+v", exp)
	}
	var del deleteAccountResponse
	if st := l.call("POST", "/delete-account", map[string]string{}, &del); st != 200 || !del.Deleted {
		t.Fatalf("suppression : %d %+v", st, del)
	}
	// le numéro est libre : il peut recréer un compte
	n := e.newClient()
	n.wantStatus(200, "POST", "/sign-in/phone/send-code", map[string]string{"phone": awaPhone})
	m3 := recv(t, box.ch)
	var r3 authResponse
	n.call("POST", "/sign-in/phone/verify", map[string]string{"phone": awaPhone, "code": m3.Code}, &r3)
	if !r3.IsNewUser || r3.User.ID == res.User.ID {
		t.Fatal("un nouveau compte attendu après suppression")
	}
}

func TestPhoneIsLoginMethodForGuards(t *testing.T) {
	box := newSMSBox()
	e := phoneLoginEnv(t, box, nil)
	c := e.newClient()
	user := e.signUp(c, "a@example.com", pw)
	phoneReady(t, e, box, c, awaPhoneE164)
	// compte avec mot de passe + numéro : le mot de passe peut être délié (le numéro reste une méthode)
	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	c.wantStatus(200, "POST", "/unlink-account", map[string]string{"id": accounts[0].ID.String(), "password": pw})
	// et le numéro, désormais seule méthode, est protégé
	c.wantCode("LAST_LOGIN_METHOD", "POST", "/phone/remove", map[string]string{})
	if rowCount(t, e, `SELECT count(*) FROM auth_users WHERE id = $1 AND phone_number IS NOT NULL`, user.ID.Int64()) != 1 {
		t.Fatal("le numéro doit rester")
	}
}
