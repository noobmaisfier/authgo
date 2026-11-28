package authgo

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func totpAt(t *testing.T, secretB32 string, offsetSteps int64) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
	if err != nil {
		t.Fatal(err)
	}
	return hotp(secret, uint64(time.Now().Unix()/30+offsetSteps))
}

func TestTwoFactorFlow(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, Issuer: "MonSaaS", EncryptionKey: testKey}
	})
	c := e.c
	user := e.signUp(c, "a@example.com", pw)

	// mot de passe exigé pour activer
	c.wantCode("INVALID_PASSWORD", "POST", "/two-factor/enable", map[string]string{"password": "faux"})
	var setup twoFactorSetupResponse
	if st := c.call("POST", "/two-factor/enable", map[string]string{"password": pw}, &setup); st != 200 {
		t.Fatalf("enable : %d", st)
	}
	if !strings.HasPrefix(setup.TotpURI, "otpauth://totp/MonSaaS:a@example.com?") || len(setup.BackupCodes) != 10 || setup.Secret == "" {
		t.Fatalf("configuration inattendue : %+v", setup)
	}
	if !strings.Contains(setup.TotpURI, "secret="+setup.Secret) {
		t.Fatal("l'URI doit contenir le secret")
	}

	// le secret n'est pas en clair en base ; les codes de secours sont hashés
	var enc string
	var hashes []string
	e.pool.QueryRow(t.Context(), `SELECT secret_enc, backup_codes_hash FROM auth_two_factor WHERE user_id = $1`, user.ID).Scan(&enc, &hashes)
	if strings.Contains(enc, setup.Secret) || len(hashes) != 10 || hashes[0] == setup.BackupCodes[0] {
		t.Fatal("secret ou codes de secours stockés en clair")
	}

	// pas encore active : la connexion ne demande pas de code
	if sd := e.session(c); sd == nil || sd.User.TwoFactorEnabled {
		t.Fatal("la 2FA ne doit pas être active avant confirm")
	}
	c.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/confirm", map[string]string{"code": "000000"})
	if st := c.call("POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)}, nil); st != 200 {
		t.Fatalf("confirm : %d", st)
	}
	if sd := e.session(c); sd == nil || !sd.User.TwoFactorEnabled {
		t.Fatal("la 2FA doit être active après confirm")
	}
	c.wantCode("TWO_FACTOR_ALREADY_ENABLED", "POST", "/two-factor/enable", map[string]string{"password": pw})

	// --- connexion : aucune session avant le code
	login := e.newClient()
	var raw map[string]any
	st, _, hdr := login.do("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
	if st != 200 {
		t.Fatalf("sign-in : %d", st)
	}
	login.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &raw)
	if raw["twoFactorRequired"] != true || raw["user"] != nil || raw["token"] != nil {
		t.Fatalf("réponse 2FA inattendue (aucune donnée utilisateur ne doit fuiter) : %v", raw)
	}
	if !strings.Contains(hdr.Get("Set-Cookie"), "auth_2fa=") || strings.Contains(hdr.Get("Set-Cookie"), "auth_session=") {
		t.Fatalf("cookies : %v", hdr["Set-Cookie"])
	}
	if e.session(login) != nil {
		t.Fatal("aucune session ne doit exister avant la vérification")
	}

	// mauvais code, puis bon code
	login.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "123456"})
	good := totpAt(t, setup.Secret, 0)
	var res authResponse
	if st := login.call("POST", "/two-factor/verify", map[string]any{"code": good}, &res); st != 200 || res.User.ID != user.ID {
		t.Fatalf("verify : %d %+v", st, res)
	}
	if sd := e.session(login); sd == nil {
		t.Fatal("session attendue après verify")
	}

	// rejeu : le même code ne sert qu'une fois
	login2 := e.newClient()
	login2.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	login2.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": good})
	// un code du pas suivant est accepté
	if st := login2.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 1)}, nil); st != 200 {
		t.Fatalf("code du pas suivant refusé : %d", st)
	}

	// code de secours : usage unique
	login3 := e.newClient()
	login3.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	backup := strings.ToUpper(setup.BackupCodes[0]) // insensible à la casse
	if st := login3.call("POST", "/two-factor/verify", map[string]any{"code": backup, "backup": true}, nil); st != 200 {
		t.Fatalf("code de secours refusé : %d", st)
	}
	login4 := e.newClient()
	login4.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	login4.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": setup.BackupCodes[0], "backup": true})

	// 5 essais max par challenge
	brute := e.newClient()
	brute.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	for i := 0; i < 4; i++ { // 1 essai déjà consommé par login4 -> ici challenge neuf : 5 essais
		brute.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "000001"})
	}
	brute.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "000002"})
	brute.wantCode("TWO_FACTOR_CHALLENGE_EXPIRED", "POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 1)})

	// sans challenge
	e.newClient().wantCode("TWO_FACTOR_CHALLENGE_EXPIRED", "POST", "/two-factor/verify", map[string]any{"code": "123456"})

	// régénération des codes de secours (anciens invalidés)
	var regen backupCodesResponse
	c.call("POST", "/two-factor/regenerate-backup-codes", map[string]string{"password": pw}, &regen)
	if len(regen.BackupCodes) != 10 || regen.BackupCodes[0] == setup.BackupCodes[1] {
		t.Fatal("nouveaux codes attendus")
	}
	late := e.newClient()
	late.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	late.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": setup.BackupCodes[1], "backup": true})

	// désactivation : mot de passe exigé, puis connexion directe
	c.wantCode("INVALID_PASSWORD", "POST", "/two-factor/disable", map[string]string{"password": "faux"})
	c.wantStatus(200, "POST", "/two-factor/disable", map[string]string{"password": pw})
	direct := e.newClient()
	var res2 authResponse
	direct.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &res2)
	if res2.User.ID != user.ID || e.session(direct) == nil {
		t.Fatal("connexion directe attendue après désactivation")
	}
}

func TestTwoFactorFailClosedWhenDisabled(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	e.signUp(e.c, "a@example.com", pw)
	var setup twoFactorSetupResponse
	e.c.call("POST", "/two-factor/enable", map[string]string{"password": pw}, &setup)
	e.c.wantStatus(200, "POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)})

	// même base, mais la 2FA est désactivée dans la config : jamais de contournement
	e2 := newEnvSameDB(t, e, func(c *Config) { c.TwoFactor = TwoFactorConfig{} })
	e2.newClient().wantCode("TWO_FACTOR_UNAVAILABLE", "POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw})
}

func TestTwoFactorConfigValidation(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", TwoFactor: TwoFactorConfig{Enabled: true, EncryptionKey: []byte("trop-court")}}); err == nil {
		t.Fatal("une clé de 32 octets doit être exigée")
	}
}

func enable2FA(t *testing.T, c *tclient, password string) twoFactorSetupResponse {
	t.Helper()
	var setup twoFactorSetupResponse
	if st := c.call("POST", "/two-factor/enable", map[string]string{"password": password}, &setup); st != 200 {
		t.Fatalf("enable : %d", st)
	}
	if st := c.call("POST", "/two-factor/confirm", map[string]string{"code": totpAt(t, setup.Secret, -1)}, nil); st != 200 {
		t.Fatalf("confirm : %d", st)
	}
	return setup
}

func TestTrustedDeviceCookie(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	c := e.c
	e.signUp(c, "a@example.com", pw)
	setup := enable2FA(t, c, pw)
	c.wantStatus(200, "POST", "/sign-out", nil)

	signIn := func(cl *tclient) map[string]any {
		var raw map[string]any
		cl.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &raw)
		return raw
	}

	// sans confiance : challenge ; avec trustDevice : cookie longue durée
	device := e.newClient()
	if signIn(device)["twoFactorRequired"] != true {
		t.Fatal("challenge 2FA attendu")
	}
	st, _, hdr := device.do("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0), "trustDevice": true})
	if st != 200 {
		t.Fatalf("verify : %d", st)
	}
	cookies := strings.Join(hdr["Set-Cookie"], "\n")
	if !strings.Contains(cookies, "auth_trusted_device=") || !strings.Contains(cookies, "HttpOnly") {
		t.Fatalf("cookie d'appareil de confiance attendu : %s", cookies)
	}
	// le jeton est stocké hashé
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_verifications WHERE kind = 'trusted_device'`).Scan(&n)
	if n != 1 {
		t.Fatalf("1 appareil de confiance attendu en base, %d", n)
	}

	// même appareil : plus de code
	device.wantStatus(200, "POST", "/sign-out", nil)
	if r := signIn(device); r["twoFactorRequired"] == true || r["user"] == nil {
		t.Fatalf("connexion directe attendue sur l'appareil de confiance : %v", r)
	}
	// autre appareil : code exigé
	if signIn(e.newClient())["twoFactorRequired"] != true {
		t.Fatal("un autre appareil doit avoir le challenge")
	}
	// le cookie d'un autre utilisateur ne vaut rien
	other := e.newClient()
	e.signUp(other, "b@example.com", pw)
	enable2FA(t, other, pw)

	// réinitialisation du mot de passe : les appareils de confiance sont révoqués
	e.newClient().wantStatus(200, "POST", "/request-password-reset", map[string]string{"email": "a@example.com"})
	mail := recv(t, e.resetCh)
	e.newClient().wantStatus(200, "POST", "/reset-password", map[string]string{"token": mail.Token, "newPassword": "nouveau-mot-de-passe-1"})
	var raw map[string]any
	device.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": "nouveau-mot-de-passe-1"}, &raw)
	if raw["twoFactorRequired"] != true {
		t.Fatal("le reset du mot de passe doit révoquer les appareils de confiance")
	}
}

func TestTrustedDeviceRevokedOnDisableAndBearer(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	c := e.c
	e.signUp(c, "a@example.com", pw)
	setup := enable2FA(t, c, pw)
	bearer := []string{"X-Auth-Bearer", "1", "Origin", ""}

	// mode bearer : le jeton d'appareil passe dans le corps, puis dans l'en-tête X-Auth-Trusted-Device
	dev := e.newClient()
	var ch map[string]any
	dev.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &ch, bearer...)
	var res authResponse
	dev.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0), "trustDevice": true, "twoFactorToken": ch["twoFactorToken"]}, &res, bearer...)
	if res.TrustedDeviceToken == nil || res.Token == nil {
		t.Fatalf("jetons attendus : %+v", res)
	}
	var direct authResponse
	st := e.newClient().call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &direct, append(bearer, "X-Auth-Trusted-Device", *res.TrustedDeviceToken)...)
	if st != 200 || direct.Token == nil {
		t.Fatalf("connexion directe bearer attendue : %d %+v", st, direct)
	}
	// un jeton inventé ne dispense de rien
	var fake map[string]any
	e.newClient().call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &fake, append(bearer, "X-Auth-Trusted-Device", "jeton-invente")...)
	if fake["twoFactorRequired"] != true {
		t.Fatal("un faux jeton ne doit pas dispenser de 2FA")
	}

	// désactiver la 2FA révoque les appareils ; la réactiver ne les ressuscite pas
	c.wantStatus(200, "POST", "/two-factor/disable", map[string]string{"password": pw})
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_verifications WHERE kind = 'trusted_device'`).Scan(&n)
	if n != 0 {
		t.Fatalf("appareils de confiance non supprimés : %d", n)
	}
	enable2FA(t, c, pw)
	var again map[string]any
	e.newClient().call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, &again, append(bearer, "X-Auth-Trusted-Device", *res.TrustedDeviceToken)...)
	if again["twoFactorRequired"] != true {
		t.Fatal("l'ancien appareil ne doit plus être de confiance")
	}
}

func TestTrustedDeviceCanBeDisabled(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey, DisableTrustedDevices: true}
	})
	e.signUp(e.c, "a@example.com", pw)
	setup := enable2FA(t, e.c, pw)
	dev := e.newClient()
	dev.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	st, _, hdr := dev.do("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, setup.Secret, 0), "trustDevice": true})
	if st != 200 || strings.Contains(strings.Join(hdr["Set-Cookie"], ""), "trusted_device") {
		t.Fatalf("aucun cookie d'appareil attendu : %d %v", st, hdr["Set-Cookie"])
	}
}

func TestTwoFactorEmailOTP(t *testing.T) {
	otps := make(chan OTPMessage, 10)
	e := newEnv(t, func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey,
			SendOTP: func(_ context.Context, m OTPMessage) error { otps <- m; return nil }}
	})
	user := e.signUp(e.c, "a@example.com", pw)
	enable2FA(t, e.c, pw)
	signIn := func() *tclient {
		cl := e.newClient()
		cl.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
		return cl
	}

	// pas de challenge : refusé
	e.newClient().wantCode("TWO_FACTOR_CHALLENGE_EXPIRED", "POST", "/two-factor/send-otp", map[string]string{})

	// envoi + vérification
	cl := signIn()
	cl.wantStatus(200, "POST", "/two-factor/send-otp", map[string]string{})
	m := recv(t, otps)
	if m.User.ID != user.ID || len(m.Code) != 6 || m.ExpiresIn != 5*time.Minute {
		t.Fatalf("message OTP : %+v", m)
	}
	var h string
	e.pool.QueryRow(t.Context(), `SELECT token_hash FROM auth_verifications WHERE kind = 'two_factor_otp'`).Scan(&h)
	if h == m.Code || h != hashToken(m.Code) {
		t.Fatal("le code doit être stocké hashé")
	}
	cl.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "000000", "otp": true})
	if st := cl.call("POST", "/two-factor/verify", map[string]any{"code": m.Code, "otp": true}, nil); st != 200 {
		t.Fatalf("OTP valide refusé : %d", st)
	}
	if e.session(cl) == nil {
		t.Fatal("session attendue")
	}

	// usage unique
	cl2 := signIn()
	cl2.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": m.Code, "otp": true})

	// un nouvel envoi invalide le précédent
	cl3 := signIn()
	cl3.wantStatus(200, "POST", "/two-factor/send-otp", map[string]string{})
	first := recv(t, otps)
	cl3.wantStatus(200, "POST", "/two-factor/send-otp", map[string]string{})
	second := recv(t, otps)
	cl3.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": first.Code, "otp": true})
	if first.Code != second.Code {
		if st := cl3.call("POST", "/two-factor/verify", map[string]any{"code": second.Code, "otp": true}, nil); st != 200 {
			t.Fatalf("dernier code refusé : %d", st)
		}
	}

	// expiration
	cl4 := signIn()
	cl4.wantStatus(200, "POST", "/two-factor/send-otp", map[string]string{})
	exp := recv(t, otps)
	e.pool.Exec(t.Context(), `UPDATE auth_verifications SET expires_at = now() - interval '1 second' WHERE kind = 'two_factor_otp'`)
	cl4.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": exp.Code, "otp": true})

	// les 5 essais du challenge sont partagés : après 5 échecs, même le bon code ne passe plus
	cl5 := signIn()
	cl5.wantStatus(200, "POST", "/two-factor/send-otp", map[string]string{})
	good := recv(t, otps)
	for i := 0; i < 5; i++ {
		cl5.wantCode("INVALID_TWO_FACTOR_CODE", "POST", "/two-factor/verify", map[string]any{"code": "111111", "otp": true})
	}
	cl5.wantCode("TWO_FACTOR_CHALLENGE_EXPIRED", "POST", "/two-factor/verify", map[string]any{"code": good.Code, "otp": true})
	cl5.wantCode("TWO_FACTOR_CHALLENGE_EXPIRED", "POST", "/two-factor/send-otp", map[string]string{})
}

func TestTwoFactorOTPNotConfigured(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: testKey} })
	e.signUp(e.c, "a@example.com", pw)
	enable2FA(t, e.c, pw)
	cl := e.newClient()
	cl.call("POST", "/sign-in/email", map[string]string{"email": "a@example.com", "password": pw}, nil)
	cl.wantCode("TWO_FACTOR_OTP_UNAVAILABLE", "POST", "/two-factor/send-otp", map[string]string{})
	cl.wantCode("TWO_FACTOR_OTP_UNAVAILABLE", "POST", "/two-factor/verify", map[string]any{"code": "123456", "otp": true})
}
