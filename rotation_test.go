package authgo

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

var (
	keyA = []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	keyB = []byte("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	keyC = []byte("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")
)

func TestKeyringBasics(t *testing.T) {
	k, err := newKeyring(keyB, [][]byte{keyA, keyA, keyB}) // doublons ignorés
	if err != nil || len(k.all) != 2 {
		t.Fatalf("trousseau : %v %d", err, len(k.all))
	}
	enc, err := k.encrypt("aad", []byte("secret"))
	if err != nil || !strings.HasPrefix(enc, keyID(keyB)+".") || !k.isCurrentForTest(enc) {
		t.Fatalf("chiffrement : %q %v", enc, err)
	}
	plain, cur, err := k.decrypt("aad", enc)
	if err != nil || string(plain) != "secret" || !cur {
		t.Fatalf("déchiffrement : %q %v %v", plain, cur, err)
	}
	// mauvaises données associées : refus (un secret ne peut pas être déplacé vers un autre compte)
	if _, _, err := k.decrypt("autre", enc); !errors.Is(err, errUnreadableSecret) {
		t.Fatalf("aad différent : %v", err)
	}
	// ancienne clé : lisible mais pas « courante »
	old, _ := newKeyring(keyA, nil)
	encOld, _ := old.encrypt("aad", []byte("vieux"))
	plain, cur, err = k.decrypt("aad", encOld)
	if err != nil || string(plain) != "vieux" || cur {
		t.Fatalf("ancienne clé : %q %v %v", plain, cur, err)
	}
	// clé inconnue
	other, _ := newKeyring(keyC, nil)
	encC, _ := other.encrypt("aad", []byte("x"))
	if _, _, err := k.decrypt("aad", encC); !errors.Is(err, errUnreadableSecret) {
		t.Fatalf("clé inconnue : %v", err)
	}
	// ancien format sans identifiant de clé : essayé avec chaque clé
	legacy, _ := encryptSecret(keyA, "aad", []byte("legacy"))
	plain, cur, err = k.decrypt("aad", legacy)
	if err != nil || string(plain) != "legacy" || cur {
		t.Fatalf("format sans préfixe : %q %v %v", plain, cur, err)
	}
	// longueur invalide
	if _, err := newKeyring([]byte("court"), nil); err == nil {
		t.Fatal("clé courte acceptée")
	}
	if _, err := newKeyring(keyA, [][]byte{[]byte("court")}); err == nil {
		t.Fatal("ancienne clé courte acceptée")
	}
}

func (k *keyring) isCurrentForTest(enc string) bool { return strings.HasPrefix(enc, k.primaryID+".") }

func twoFactorEnvWithKeys(t *testing.T, base *testEnv, primary []byte, previous ...[]byte) *testEnv {
	t.Helper()
	mut := func(c *Config) {
		c.TwoFactor = TwoFactorConfig{Enabled: true, EncryptionKey: primary, PreviousEncryptionKeys: previous}
	}
	if base == nil {
		return newEnv(t, mut)
	}
	return newEnvSameDB(t, base, mut)
}

func secretPrefixes(t *testing.T, e *testEnv) map[string]int {
	t.Helper()
	rows, err := e.pool.Query(t.Context(), `SELECT secret_enc FROM auth_two_factor`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		rows.Scan(&s)
		id, _, ok := strings.Cut(s, ".")
		if !ok {
			id = "legacy"
		}
		out[id]++
	}
	return out
}

func signInWithCode(t *testing.T, e *testEnv, email, secretB32 string, offset int64) int {
	t.Helper()
	cl := e.newClient()
	cl.call("POST", "/sign-in/email", map[string]string{"email": email, "password": pw}, nil)
	return cl.call("POST", "/two-factor/verify", map[string]any{"code": totpAt(t, secretB32, offset)}, nil)
}

func TestRotateTwoFactorKeysWithoutDowntime(t *testing.T) {
	// 1. production avec la clé A : trois utilisateurs ont la 2FA
	e := twoFactorEnvWithKeys(t, nil, keyA)
	secrets := map[string]string{}
	for _, email := range []string{"u1@example.com", "u2@example.com", "u3@example.com"} {
		c := e.newClient()
		e.signUp(c, email, pw)
		secrets[email] = enable2FA(t, c, pw).Secret
	}
	if p := secretPrefixes(t, e); p[keyID(keyA)] != 3 {
		t.Fatalf("3 secrets sous la clé A attendus : %v", p)
	}

	// 2. déploiement : B devient la clé courante, A passe en « précédente ». Tout continue de fonctionner.
	e2 := twoFactorEnvWithKeys(t, e, keyB, keyA)
	for email, secret := range secrets {
		if st := signInWithCode(t, e2, email, secret, 0); st != 200 {
			t.Fatalf("%s : connexion avec une donnée encore sous l'ancienne clé : %d", email, st)
		}
	}

	// 3. rotation
	rep, err := e2.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.TwoFactor.Rotated != 3 || rep.TwoFactor.AlreadyCurrent != 0 || rep.TwoFactor.Unreadable != 0 || rep.Done() {
		t.Fatalf("rotation : %+v %v", rep, err)
	}
	if p := secretPrefixes(t, e); p[keyID(keyB)] != 3 || len(p) != 1 {
		t.Fatalf("tous les secrets doivent être sous la clé B : %v", p)
	}
	// idempotent : la 2e passe n'a plus rien à faire -> Done
	rep, err = e2.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.TwoFactor.Rotated != 0 || rep.TwoFactor.AlreadyCurrent != 3 || !rep.Done() {
		t.Fatalf("2e passe : %+v %v", rep, err)
	}

	// 4. l'ancienne clé peut être retirée : une instance qui ne connaît que B fonctionne
	e3 := twoFactorEnvWithKeys(t, e, keyB)
	for email, secret := range secrets {
		if st := signInWithCode(t, e3, email, secret, 1); st != 200 {
			t.Fatalf("%s : connexion après retrait de la clé A : %d", email, st)
		}
	}
}

func TestRotateReportsSecretsItCannotRead(t *testing.T) {
	e := twoFactorEnvWithKeys(t, nil, keyA)
	c := e.newClient()
	e.signUp(c, "a@example.com", pw)
	enable2FA(t, c, pw)
	before := secretPrefixes(t, e)

	// la clé A a été retirée trop tôt : la rotation signale, sans rien casser ni modifier
	e2 := twoFactorEnvWithKeys(t, e, keyC)
	rep, err := e2.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.TwoFactor.Unreadable != 1 || rep.TwoFactor.Rotated != 0 || rep.Done() {
		t.Fatalf("rapport : %+v %v", rep, err)
	}
	after := secretPrefixes(t, e)
	if len(after) != 1 || after[keyID(keyA)] != before[keyID(keyA)] {
		t.Fatalf("les données illisibles ne doivent pas être modifiées : %v -> %v", before, after)
	}
}

func TestRotateMigratesLegacyFormat(t *testing.T) {
	e := twoFactorEnvWithKeys(t, nil, keyA)
	c := e.newClient()
	user := e.signUp(c, "a@example.com", pw)
	// un secret écrit avant l'introduction du trousseau : pas de préfixe d'identifiant de clé
	secret := []byte("12345678901234567890")
	legacy, _ := encryptSecret(keyA, strconv.FormatInt(user.ID.Int64(), 10), secret)
	e.pool.Exec(t.Context(), `INSERT INTO auth_two_factor (user_id, secret_enc) VALUES ($1, $2)`, user.ID.Int64(), legacy)
	e.pool.Exec(t.Context(), `UPDATE auth_users SET two_factor_enabled = true WHERE id = $1`, user.ID.Int64())
	if p := secretPrefixes(t, e); p["legacy"] != 1 {
		t.Fatalf("format sans préfixe attendu : %v", p)
	}

	// toujours lisible tel quel (même clé)...
	b32 := totpSecretString(secret)
	if st := signInWithCode(t, e, "a@example.com", b32, 0); st != 200 {
		t.Fatalf("connexion avec l'ancien format : %d", st)
	}
	// ... et converti par la rotation, même sans changement de clé
	rep, err := e.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.TwoFactor.Rotated != 1 {
		t.Fatalf("rotation : %+v %v", rep, err)
	}
	if p := secretPrefixes(t, e); p[keyID(keyA)] != 1 || len(p) != 1 {
		t.Fatalf("format à jour attendu : %v", p)
	}
	if st := signInWithCode(t, e, "a@example.com", b32, 1); st != 200 {
		t.Fatalf("connexion après conversion : %d", st)
	}
}

func TestRotationDoesNotOverwriteConcurrentChange(t *testing.T) {
	e := twoFactorEnvWithKeys(t, nil, keyA)
	c := e.newClient()
	user := e.signUp(c, "a@example.com", pw)
	enable2FA(t, c, pw)
	var current string
	e.pool.QueryRow(t.Context(), `SELECT secret_enc FROM auth_two_factor WHERE user_id = $1`, user.ID).Scan(&current)

	// la ligne a changé depuis la lecture : le remplacement doit être refusé
	ok, err := e.auth.dbReplaceTwoFactorSecret(t.Context(), user.ID, "valeur-lue-auparavant", "nouveau")
	if err != nil || ok {
		t.Fatalf("remplacement d'une valeur périmée accepté : %v %v", ok, err)
	}
	var now string
	e.pool.QueryRow(t.Context(), `SELECT secret_enc FROM auth_two_factor WHERE user_id = $1`, user.ID).Scan(&now)
	if now != current {
		t.Fatal("la valeur concurrente a été écrasée")
	}
	if ok, _ := e.auth.dbReplaceTwoFactorSecret(t.Context(), user.ID, current, "nouveau"); !ok {
		t.Fatal("le remplacement d'une valeur à jour doit réussir")
	}
}

func TestRotateWithManyRowsUsesPages(t *testing.T) {
	e := twoFactorEnvWithKeys(t, nil, keyA)
	// 450 comptes (plus de 2 pages de 200) : insérés directement, chiffrés avec A
	enc := func(uid string) string { s, _ := encryptSecretForTest(keyA, uid); return s }
	for i := 0; i < 450; i++ {
		uid := "u" + strings.Repeat("0", 4-len(itoa(i))) + itoa(i)
		var id int64
		if err := e.pool.QueryRow(t.Context(), `INSERT INTO auth_users (name, email) VALUES ('x', $1) RETURNING id`, uid+"@example.com").Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.pool.Exec(t.Context(), `INSERT INTO auth_two_factor (user_id, secret_enc) VALUES ($1, $2)`, id, enc(strconv.FormatInt(id, 10))); err != nil {
			t.Fatal(err)
		}
	}
	e2 := twoFactorEnvWithKeys(t, e, keyB, keyA)
	rep, err := e2.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.TwoFactor.Rotated != 450 || rep.TwoFactor.Unreadable != 0 {
		t.Fatalf("rotation par pages : %+v %v", rep, err)
	}
	if p := secretPrefixes(t, e); p[keyID(keyB)] != 450 || len(p) != 1 {
		t.Fatalf("préfixes : %v", p)
	}
}

func encryptSecretForTest(key []byte, uid string) (string, error) {
	return encryptSecret(key, uid, []byte("12345678901234567890"))
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}

func TestRotateOAuthTokens(t *testing.T) {
	idp := newFakeIdP(t)
	mk := func(base *testEnv, primary []byte, previous ...[]byte) *testEnv {
		mut := func(c *Config) {
			c.TrustedOrigins = []string{"https://app.example.com"}
			c.OAuth = OAuthConfig{Providers: []OAuthProvider{idp.provider()}, StoreTokens: true, TokenEncryptionKey: primary, PreviousTokenEncryptionKeys: previous}
		}
		if base == nil {
			return newEnv(t, mut)
		}
		return newEnvSameDB(t, base, mut)
	}
	e := mk(nil, keyA)
	userID, _ := webLogin(t, e, idp)

	prefixes := func() map[string]int {
		out := map[string]int{}
		rows, _ := e.pool.Query(t.Context(), `SELECT access_token_enc, refresh_token_enc FROM auth_accounts WHERE access_token_enc IS NOT NULL`)
		defer rows.Close()
		for rows.Next() {
			var a, r string
			rows.Scan(&a, &r)
			ia, _, _ := strings.Cut(a, ".")
			ir, _, _ := strings.Cut(r, ".")
			out[ia]++
			out[ir]++
		}
		return out
	}
	if p := prefixes(); p[keyID(keyA)] != 2 {
		t.Fatalf("access + refresh sous la clé A attendus : %v", p)
	}

	e2 := mk(e, keyB, keyA)
	if tok, err := e2.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err != nil || tok.AccessToken != "at-123" {
		t.Fatalf("lecture sous l'ancienne clé : %+v %v", tok, err)
	}
	rep, err := e2.auth.RotateEncryptionKeys(t.Context())
	if err != nil || rep.OAuthTokens.Rotated != 1 || rep.OAuthTokens.Unreadable != 0 {
		t.Fatalf("rotation des tokens : %+v %v", rep, err)
	}
	if p := prefixes(); p[keyID(keyB)] != 2 || len(p) != 1 {
		t.Fatalf("access et refresh doivent être sous la clé B : %v", p)
	}
	rep, _ = e2.auth.RotateEncryptionKeys(t.Context())
	if !rep.Done() || rep.OAuthTokens.AlreadyCurrent != 1 {
		t.Fatalf("2e passe : %+v", rep)
	}

	// ancienne clé retirée : lecture ET rafraîchissement (qui déchiffre le refresh token) fonctionnent
	e3 := mk(e, keyB)
	expireTokens(t, e, userID)
	if tok, err := e3.auth.OAuthAccessToken(t.Context(), userID, "fakeidp"); err != nil || tok.AccessToken != "at-refreshed-1" {
		t.Fatalf("rafraîchissement après rotation : %+v %v", tok, err)
	}
}

func TestPreviousKeysValidation(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost",
		TwoFactor: TwoFactorConfig{Enabled: true, EncryptionKey: keyB, PreviousEncryptionKeys: [][]byte{[]byte("court")}}}); err == nil {
		t.Fatal("ancienne clé 2FA invalide acceptée")
	}
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost",
		OAuth: OAuthConfig{StoreTokens: true, TokenEncryptionKey: keyB, PreviousTokenEncryptionKeys: [][]byte{[]byte("court")}}}); err == nil {
		t.Fatal("ancienne clé de tokens invalide acceptée")
	}
	// sans 2FA ni StoreTokens, la rotation ne fait rien et ne plante pas
	rep, err := e.auth.RotateEncryptionKeys(t.Context())
	if err != nil || !rep.Done() {
		t.Fatalf("rotation sans clés : %+v %v", rep, err)
	}
}
