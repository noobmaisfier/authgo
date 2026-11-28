package authgo

import (
	"context"
	"strings"
	"testing"
	"time"
)

// smsBox collecte les SMS « envoyés » par authgo.
type smsBox struct{ ch chan SMSMessage }

func newSMSBox() *smsBox { return &smsBox{ch: make(chan SMSMessage, 20)} }

func (b *smsBox) send(_ context.Context, m SMSMessage) error { b.ch <- m; return nil }

func smsEnv(t *testing.T, box *smsBox, mutate func(*Config)) *testEnv {
	return newEnv(t, func(c *Config) {
		c.SMS = SMSConfig{Send: box.send}
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey}
		if mutate != nil {
			mutate(c)
		}
	})
}

func TestPhoneVerificationFlow(t *testing.T) {
	box := newSMSBox()
	e := smsEnv(t, box, nil)
	c := e.c
	user := e.signUp(c, "a@example.com", pw)

	c.wantCode("INVALID_PASSWORD", "POST", "/phone/send-code", map[string]string{"phone": "+221771234567", "password": "faux"})
	for _, bad := range []string{"771234567", "+0771234567", "+22177", "abc", "+221 77 12 34 5678901234"} {
		c.wantCode("INVALID_PHONE", "POST", "/phone/send-code", map[string]string{"phone": bad, "password": pw})
	}
	e.newClient().wantCode("UNAUTHORIZED", "POST", "/phone/send-code", map[string]string{"phone": "+221771234567"})

	// le numéro est normalisé ; rien n'est enregistré sur le compte tant que le code n'est pas saisi
	c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221 77 123-45-67", "password": pw})
	m := recv(t, box.ch)
	if m.Phone != "+221771234567" || len(m.Code) != 6 || m.Purpose != "verify_phone" || m.User.ID != user.ID || m.ExpiresIn != 10*time.Minute {
		t.Fatalf("SMS : %+v", m)
	}
	if sd := e.session(c); sd.User.PhoneNumber != nil {
		t.Fatal("un numéro non vérifié ne doit pas être enregistré")
	}
	var h string
	e.pool.QueryRow(t.Context(), `SELECT token_hash FROM auth_verifications WHERE kind = 'phone_verify'`).Scan(&h)
	if h != hashToken(m.Code) {
		t.Fatal("le code doit être stocké hashé")
	}

	c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": "000000"})
	c.wantStatus(200, "POST", "/phone/verify", map[string]string{"code": m.Code})
	sd := e.session(c)
	if sd.User.PhoneNumber == nil || *sd.User.PhoneNumber != "+221771234567" {
		t.Fatalf("numéro vérifié attendu : %+v", sd.User.PhoneNumber)
	}
	c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": m.Code}) // usage unique

	// suppression : mot de passe exigé
	c.wantCode("INVALID_PASSWORD", "POST", "/phone/remove", map[string]string{"password": "faux"})
	c.wantStatus(200, "POST", "/phone/remove", map[string]string{"password": pw})
	if e.session(c).User.PhoneNumber != nil {
		t.Fatal("numéro supprimé attendu")
	}
}

func TestPhoneVerificationRules(t *testing.T) {
	box := newSMSBox()
	e := smsEnv(t, box, nil)
	a, b := e.newClient(), e.newClient()
	e.signUp(a, "a@example.com", pw)
	e.signUp(b, "b@example.com", pw)
	verify := func(c *tclient) int {
		c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221771234567", "password": pw})
		m := recv(t, box.ch)
		st, _, _ := c.do("POST", "/phone/verify", map[string]string{"code": m.Code})
		return st
	}
	if st := verify(a); st != 200 {
		t.Fatalf("1er utilisateur : %d", st)
	}
	// un numéro vérifié appartient à un seul compte
	if st := verify(b); st != 409 {
		t.Fatalf("2e utilisateur : %d, 409 PHONE_IN_USE attendu", st)
	}

	// 5 essais maximum par code
	c := e.newClient()
	e.signUp(c, "c@example.com", pw)
	c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221770000001", "password": pw})
	good := recv(t, box.ch)
	for i := 0; i < 5; i++ {
		c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": "111111"})
	}
	c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": good.Code})

	// un nouvel envoi remplace le précédent code
	c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221770000001", "password": pw})
	first := recv(t, box.ch)
	c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221770000001", "password": pw})
	second := recv(t, box.ch)
	if first.Code != second.Code {
		c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": first.Code})
		c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": "+221770000001", "password": pw})
		second = recv(t, box.ch)
	}
	// expiration
	e.pool.Exec(t.Context(), `UPDATE auth_verifications SET expires_at = now() - interval '1 second' WHERE kind = 'phone_verify'`)
	c.wantCode("INVALID_PHONE_CODE", "POST", "/phone/verify", map[string]string{"code": second.Code})
}

func TestSMSRateLimits(t *testing.T) {
	box := newSMSBox()
	e := smsEnv(t, box, func(c *Config) { c.SMS.MaxPerUserPerHour = 2; c.SMS.MaxPerPhonePerDay = 3 })
	a := e.newClient()
	e.signUp(a, "a@example.com", pw)
	send := func(c *tclient, phone string) {
		c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": phone, "password": pw})
		recv(t, box.ch)
	}
	// par utilisateur et par heure : 2 SMS, le 3e est refusé, même vers un autre numéro
	send(a, "+221770000001")
	send(a, "+221770000002")
	a.wantCode("SMS_RATE_LIMITED", "POST", "/phone/send-code", map[string]string{"phone": "+221770000003", "password": pw})
	select {
	case m := <-box.ch:
		t.Fatalf("aucun SMS ne doit partir quand le plafond est atteint : %+v", m)
	case <-time.After(150 * time.Millisecond):
	}

	// par numéro et par jour : tous utilisateurs confondus (anti « SMS pumping » / harcèlement d'un numéro)
	var users []*tclient
	for i, email := range []string{"u1@example.com", "u2@example.com", "u3@example.com", "u4@example.com"} {
		c := e.newClient()
		e.signUp(c, email, pw)
		users = append(users, c)
		_ = i
	}
	// le numéro +221770000001 a déjà reçu 1 SMS (utilisateur a) : 2 de plus passent, le 4e est bloqué
	send(users[0], "+221770000001")
	send(users[1], "+221770000001")
	users[2].wantCode("SMS_RATE_LIMITED", "POST", "/phone/send-code", map[string]string{"phone": "+221770000001", "password": pw})
	send(users[2], "+221770000009") // un autre numéro reste possible
}

func TestSMSNotConfigured(t *testing.T) {
	e := newEnv(t, nil)
	e.signUp(e.c, "a@example.com", pw)
	e.c.wantCode("SMS_UNAVAILABLE", "POST", "/phone/send-code", map[string]string{"phone": "+221771234567", "password": pw})
}

// ---------- 2FA par SMS ----------

func phoneReady(t *testing.T, e *testEnv, box *smsBox, c *tclient, phone string) {
	t.Helper()
	c.wantStatus(200, "POST", "/phone/send-code", map[string]string{"phone": phone, "password": pw})
	m := recv(t, box.ch)
	c.wantStatus(200, "POST", "/phone/verify", map[string]string{"code": m.Code})
}

func TestTwoFactorSMSFallback(t *testing.T) {
	box := newSMSBox()
	mails := make(chan OTPMessage, 5)
	e := smsEnv(t, box, func(c *Config) {
		c.TwoFactor.SendOTP = func(_ context.Context, m OTPMessage) error { mails <- m; return nil }
	})
	user := e.signUp(e.c, "a@example.com", pw)
	phoneReady(t, e, box, e.c, "+221771234567")
	enable2FA(t, e.c, pw)
	signIn := func() *tclient {
		cl := e.newClient()
		cl.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
		return cl
	}

	// canal SMS explicite : destination masquée, message avec le bon motif
	cl := signIn()
	var sent otpSentResponse
	if st := cl.call("POST", "/two-factor/send-otp", map[string]string{"channel": "sms"}, &sent); st != 200 || sent.SentTo != "+221*******67" {
		t.Fatalf("send-otp sms : %d %+v", st, sent)
	}
	m := recv(t, box.ch)
	if m.Purpose != "two_factor" || m.Phone != "+221771234567" || m.User.ID != user.ID || len(m.Code) != 6 {
		t.Fatalf("SMS 2FA : %+v", m)
	}
	cl.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "000000", "otp": true})
	if st := cl.call("POST", "/two-factor/verify", map[string]any{"code": m.Code, "otp": true}, nil); st != 200 || e.session(cl) == nil {
		t.Fatalf("connexion par code SMS : %d", st)
	}

	// canal par défaut : email quand il est configuré ; destination masquée
	cl2 := signIn()
	if st := cl2.call("POST", "/two-factor/send-otp", map[string]string{}, &sent); st != 200 || sent.SentTo != "***@example.com" {
		t.Fatalf("send-otp défaut : %d %+v", st, sent)
	}
	recv(t, mails)

	// canal inconnu
	cl2.wantCode("INVALID_BODY", "POST", "/two-factor/send-otp", map[string]string{"channel": "pigeon"})

	// les SMS de 2FA comptent dans les plafonds
	e.pool.Exec(t.Context(), `INSERT INTO auth_sms_log (user_id, phone, purpose) SELECT $1, '+221771234567', 'two_factor' FROM generate_series(1, 10)`, user.ID)
	cl3 := signIn()
	cl3.wantCode("SMS_RATE_LIMITED", "POST", "/two-factor/send-otp", map[string]string{"channel": "sms"})
}

func TestTwoFactorSMSNeedsVerifiedPhone(t *testing.T) {
	box := newSMSBox()
	e := smsEnv(t, box, nil) // SMS seulement : pas de SendOTP par email
	e.signUp(e.c, "a@example.com", pw)
	enable2FA(t, e.c, pw)
	cl := e.newClient()
	cl.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)

	// pas de numéro vérifié : refusé, aucun SMS
	cl.wantCode("PHONE_NOT_SET", "POST", "/two-factor/send-otp", map[string]string{})
	cl.wantCode("PHONE_NOT_SET", "POST", "/two-factor/send-otp", map[string]string{"channel": "sms"})
	// le canal email n'est pas configuré
	cl.wantCode("TWO_FACTOR_OTP_UNAVAILABLE", "POST", "/two-factor/send-otp", map[string]string{"channel": "email"})
	select {
	case m := <-box.ch:
		t.Fatalf("aucun SMS attendu : %+v", m)
	case <-time.After(150 * time.Millisecond):
	}

	// avec un numéro vérifié, le défaut devient le SMS
	e.pool.Exec(t.Context(), `UPDATE auth_users SET phone_number = '+221771234567'`)
	var sent otpSentResponse
	if st := cl.call("POST", "/two-factor/send-otp", map[string]string{}, &sent); st != 200 || !strings.HasSuffix(sent.SentTo, "67") {
		t.Fatalf("défaut SMS : %d %+v", st, sent)
	}
	m := recv(t, box.ch)
	if st := cl.call("POST", "/two-factor/verify", map[string]any{"code": m.Code, "otp": true}, nil); st != 200 {
		t.Fatalf("verify : %d", st)
	}
}

func TestMasking(t *testing.T) {
	for in, want := range map[string]string{
		"alice@example.com": "a***@example.com",
		"a@example.com":     "***@example.com",
		"+221771234567":     "+221*******67",
		"+33612345678":      "+336******78",
	} {
		got := maskEmail(in)
		if strings.HasPrefix(in, "+") {
			got = maskPhone(in)
		}
		if got != want {
			t.Fatalf("masque de %q : %q, attendu %q", in, got, want)
		}
	}
}
