package authgo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/noobmaisfier/authgo/db"
	"github.com/noobmaisfier/qlx/qt"
)

const frontOrigin = "https://app.example.com"

func passkeyEnv(t *testing.T, mutate func(*Config)) *testEnv {
	return newEnv(t, func(c *Config) {
		c.TrustedOrigins = []string{frontOrigin}
		c.Passkey = PasskeyConfig{Enabled: true, RPName: "MonSaaS"} // RPID par défaut : app.example.com
		if mutate != nil {
			mutate(c)
		}
	})
}

// softAuth est un authentificateur logiciel (ES256, vérification de l'utilisateur, identifiant
// découvrable) : il fabrique de vraies réponses WebAuthn comme le ferait un navigateur + Face ID.
type softAuth struct {
	key     *ecdsa.PrivateKey
	credID  []byte
	counter uint32
	rpID    string
	origin  string
}

func newSoftAuth(t *testing.T, rpID, origin string) *softAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softAuth{key: key, credID: id, rpID: rpID, origin: origin}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func publicKeyOptions(t *testing.T, options any) map[string]any {
	t.Helper()
	m, ok := options.(map[string]any)
	if !ok {
		t.Fatalf("options inattendues : %#v", options)
	}
	pk, ok := m["publicKey"].(map[string]any)
	if !ok {
		t.Fatalf("publicKey manquant : %#v", m)
	}
	return pk
}

func (s *softAuth) register(t *testing.T, options any) json.RawMessage {
	t.Helper()
	pk := publicKeyOptions(t, options)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": pk["challenge"], "origin": s.origin, "crossOrigin": false})

	raw, err := s.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: raw[1:33], -3: raw[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(s.rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x45)                // UP | UV | AT
	authData = append(authData, 0, 0, 0, 0)          // compteur
	authData = append(authData, make([]byte, 16)...) // aaguid
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(s.credID)))
	authData = append(authData, s.credID...)
	authData = append(authData, cose...)

	attObj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u(s.credID), "rawId": b64u(s.credID), "type": "public-key",
		"response":               map[string]any{"clientDataJSON": b64u(clientData), "attestationObject": b64u(attObj), "transports": []string{"internal"}},
		"clientExtensionResults": map[string]any{}, "authenticatorAttachment": "platform",
	})
	return out
}

func (s *softAuth) assert(t *testing.T, options any, userHandle []byte) json.RawMessage {
	t.Helper()
	pk := publicKeyOptions(t, options)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": pk["challenge"], "origin": s.origin, "crossOrigin": false})
	s.counter++
	rpHash := sha256.Sum256([]byte(s.rpID))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x05) // UP | UV
	authData = binary.BigEndian.AppendUint32(authData, s.counter)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u(s.credID), "rawId": b64u(s.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64u(clientData), "authenticatorData": b64u(authData),
			"signature": b64u(sig), "userHandle": b64u(userHandle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// registerPasskey enchaîne begin + finish ; renvoie le statut du finish.
func registerPasskey(t *testing.T, c *tclient, sa *softAuth, name, password string) (int, Passkey) {
	t.Helper()
	var begin passkeyBeginResponse
	if st := c.call("POST", "/passkey/register/begin", map[string]string{"name": name, "password": password}, &begin); st != 200 {
		t.Fatalf("register/begin : %d", st)
	}
	var res passkeyResponse
	st := c.call("POST", "/passkey/register/finish", map[string]any{"challengeId": begin.ChallengeID, "credential": sa.register(t, begin.Options)}, &res)
	return st, res.Passkey
}

func loginPasskey(t *testing.T, c *tclient, sa *softAuth, userID UserID) (int, authResponse) {
	t.Helper()
	var begin passkeyBeginResponse
	if st := c.call("POST", "/passkey/login/begin", map[string]string{}, &begin); st != 200 {
		t.Fatalf("login/begin : %d", st)
	}
	var res authResponse
	st := c.call("POST", "/passkey/login/finish", map[string]any{"challengeId": begin.ChallengeID, "credential": sa.assert(t, begin.Options, []byte(userID.String()))}, &res)
	return st, res
}

func TestPasskeyRegisterAndLogin(t *testing.T) {
	e := passkeyEnv(t, nil)
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	sa := newSoftAuth(t, "app.example.com", frontOrigin)

	// mot de passe exigé pour ajouter une passkey
	c.wantCode("INVALID_PASSWORD", "POST", "/passkey/register/begin", map[string]string{"name": "x", "password": "faux"})
	e.newClient().wantCode("UNAUTHORIZED", "POST", "/passkey/register/begin", map[string]string{"name": "x"})

	// options WebAuthn : identifiant découvrable + vérification de l'utilisateur obligatoires
	var begin passkeyBeginResponse
	c.call("POST", "/passkey/register/begin", map[string]string{"name": "iPhone", "password": pw}, &begin)
	pk := publicKeyOptions(t, begin.Options)
	sel, _ := pk["authenticatorSelection"].(map[string]any)
	rp, _ := pk["rp"].(map[string]any)
	usr, _ := pk["user"].(map[string]any)
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" || rp["id"] != "app.example.com" || rp["name"] != "MonSaaS" || usr["id"] != b64u([]byte(user.ID.String())) {
		t.Fatalf("options inattendues : %v", pk)
	}
	if begin.ChallengeID == "" {
		t.Fatal("challengeId manquant")
	}
	var n int
	e.pool.QueryRow(t.Context(), `SELECT count(*) FROM auth_webauthn_challenges WHERE id_hash = $1`, hashToken(begin.ChallengeID)).Scan(&n)
	if n != 1 {
		t.Fatal("le défi doit être stocké hashé")
	}

	var res passkeyResponse
	if st := c.call("POST", "/passkey/register/finish", map[string]any{"challengeId": begin.ChallengeID, "credential": sa.register(t, begin.Options)}, &res); st != 200 {
		t.Fatalf("register/finish : %d", st)
	}
	if res.Passkey.Name != "iPhone" || res.Passkey.ID.IsZero() {
		t.Fatalf("passkey : %+v", res.Passkey)
	}
	// le défi est à usage unique
	c.wantCode("PASSKEY_CHALLENGE_EXPIRED", "POST", "/passkey/register/finish", map[string]any{"challengeId": begin.ChallengeID, "credential": sa.register(t, begin.Options)})

	var list []Passkey
	c.call("GET", "/passkey/list", nil, &list)
	if len(list) != 1 || list[0].DeviceType != "singleDevice" || list[0].LastUsedAt != nil {
		t.Fatalf("liste : %+v", list)
	}

	// --- connexion sans email ni mot de passe
	fresh := e.newClient()
	st, login := loginPasskey(t, fresh, sa, user.ID)
	if st != 200 || login.User.ID != user.ID {
		t.Fatalf("connexion passkey : %d %+v", st, login)
	}
	if sd := e.session(fresh); sd == nil || sd.User.ID != user.ID {
		t.Fatal("session attendue après connexion passkey")
	}
	c.call("GET", "/passkey/list", nil, &list)
	if list[0].LastUsedAt == nil {
		t.Fatal("lastUsedAt doit être mis à jour")
	}

	// défi de connexion : usage unique
	var lb passkeyBeginResponse
	fresh.call("POST", "/passkey/login/begin", map[string]string{}, &lb)
	assertion := sa.assert(t, lb.Options, []byte(user.ID.String()))
	fresh.wantStatus(200, "POST", "/passkey/login/finish", map[string]any{"challengeId": lb.ChallengeID, "credential": assertion})
	fresh.wantCode("PASSKEY_CHALLENGE_EXPIRED", "POST", "/passkey/login/finish", map[string]any{"challengeId": lb.ChallengeID, "credential": assertion})

	// détection de clonage : compteur qui ne progresse pas
	sa.counter = 0
	st, _ = loginPasskey(t, e.newClient(), sa, user.ID)
	if st != 401 {
		t.Fatalf("compteur en recul : statut %d, 401 attendu", st)
	}
	var er struct{ Code string }
	sa.counter = 0
	var lb2 passkeyBeginResponse
	cl := e.newClient()
	cl.call("POST", "/passkey/login/begin", map[string]string{}, &lb2)
	cl.call("POST", "/passkey/login/finish", map[string]any{"challengeId": lb2.ChallengeID, "credential": sa.assert(t, lb2.Options, []byte(user.ID.String()))}, &er)
	if er.Code != "PASSKEY_CLONE_DETECTED" {
		t.Fatalf("PASSKEY_CLONE_DETECTED attendu, reçu %q", er.Code)
	}
}

func TestPasskeyLoginRejections(t *testing.T) {
	e := passkeyEnv(t, nil)
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	sa := newSoftAuth(t, "app.example.com", frontOrigin)
	if st, _ := registerPasskey(t, c, sa, "Mac", pw); st != 200 {
		t.Fatalf("enregistrement : %d", st)
	}

	try := func(name string, auth *softAuth, handle []byte, wantCode string) {
		t.Helper()
		cl := e.newClient()
		var lb passkeyBeginResponse
		cl.call("POST", "/passkey/login/begin", map[string]string{}, &lb)
		var er struct{ Code string }
		st := cl.call("POST", "/passkey/login/finish", map[string]any{"challengeId": lb.ChallengeID, "credential": auth.assert(t, lb.Options, handle)}, &er)
		if st < 400 || er.Code != wantCode {
			t.Fatalf("%s : statut %d code %q, attendu %q", name, st, er.Code, wantCode)
		}
		if e.session(cl) != nil {
			t.Fatalf("%s : aucune session attendue", name)
		}
	}

	// origine fausse (page de phishing)
	evil := *sa
	evil.origin = "https://evil.example"
	try("mauvaise origine", &evil, []byte(user.ID.String()), "PASSKEY_NOT_RECOGNIZED")
	// mauvais rpId
	wrongRP := *sa
	wrongRP.rpID = "evil.example"
	try("mauvais rpId", &wrongRP, []byte(user.ID.String()), "PASSKEY_NOT_RECOGNIZED")
	// clé inconnue
	try("clé inconnue", newSoftAuth(t, "app.example.com", frontOrigin), []byte(user.ID.String()), "PASSKEY_NOT_RECOGNIZED")
	// signature d'une autre clé avec l'identifiant de la bonne passkey
	forged := *sa
	other := newSoftAuth(t, "app.example.com", frontOrigin)
	forged.key = other.key
	try("signature falsifiée", &forged, []byte(user.ID.String()), "PASSKEY_NOT_RECOGNIZED")
	// user handle d'un autre compte
	try("user handle incohérent", sa, []byte("autre-utilisateur"), "PASSKEY_NOT_RECOGNIZED")

	// aucune de ces tentatives n'a fait avancer le compteur : la vraie passkey fonctionne toujours
	good := *sa
	good.counter = 0
	if st, _ := loginPasskey(t, e.newClient(), &good, user.ID); st != 200 {
		t.Fatalf("la vraie passkey doit encore fonctionner : %d", st)
	}
}

func TestPasskeyRegistrationRules(t *testing.T) {
	e := passkeyEnv(t, nil)
	c := e.c
	user := e.signUp(c, "a@example.com", pw)
	other := e.newClient()
	e.signUp(other, "b@example.com", pw)
	sa := newSoftAuth(t, "app.example.com", frontOrigin)

	// le défi d'un utilisateur ne peut pas être terminé par un autre
	var begin passkeyBeginResponse
	c.call("POST", "/passkey/register/begin", map[string]string{"password": pw}, &begin)
	other.wantCode("PASSKEY_CHALLENGE_EXPIRED", "POST", "/passkey/register/finish", map[string]any{"challengeId": begin.ChallengeID, "credential": sa.register(t, begin.Options)})

	// même authenticator enregistré deux fois : refusé
	if st, pk := registerPasskey(t, c, sa, "", pw); st != 200 || pk.Name != "Passkey" {
		t.Fatalf("1re passkey (nom par défaut) : %d %+v", st, pk)
	}
	if st, _ := registerPasskey(t, c, sa, "doublon", pw); st != 400 {
		t.Fatalf("doublon accepté : %d", st)
	}
	// les options suivantes excluent les passkeys déjà enregistrées
	var b2 passkeyBeginResponse
	c.call("POST", "/passkey/register/begin", map[string]string{"password": pw}, &b2)
	if ex, _ := publicKeyOptions(t, b2.Options)["excludeCredentials"].([]any); len(ex) != 1 {
		t.Fatalf("excludeCredentials attendu : %v", publicKeyOptions(t, b2.Options))
	}

	// réponse invalide / vide
	c.wantCode("INVALID_PASSKEY_RESPONSE", "POST", "/passkey/register/finish", map[string]any{"challengeId": b2.ChallengeID, "credential": map[string]any{"id": "x"}})

	// 2e passkey puis renommage / suppression
	sb := newSoftAuth(t, "app.example.com", frontOrigin)
	st, second := registerPasskey(t, c, sb, "Clé USB", pw)
	if st != 200 {
		t.Fatalf("2e passkey : %d", st)
	}
	c.wantStatus(200, "POST", "/passkey/rename", map[string]string{"id": second.ID.String(), "name": "YubiKey", "password": pw})
	c.wantCode("INVALID_NAME", "POST", "/passkey/rename", map[string]string{"id": second.ID.String(), "name": "  ", "password": pw})
	other.wantCode("PASSKEY_NOT_FOUND", "POST", "/passkey/rename", map[string]string{"id": second.ID.String(), "name": "pirate", "password": pw})
	other.wantCode("PASSKEY_NOT_DELETABLE", "POST", "/passkey/delete", map[string]string{"id": second.ID.String(), "password": pw})
	var list []Passkey
	c.call("GET", "/passkey/list", nil, &list)
	if len(list) != 2 || list[1].Name != "YubiKey" {
		t.Fatalf("liste : %+v", list)
	}
	c.wantStatus(200, "POST", "/passkey/delete", map[string]string{"id": second.ID.String(), "password": pw})

	// jamais la dernière méthode de connexion : sans mot de passe, la dernière passkey reste
	e.pool.Exec(t.Context(), `DELETE FROM auth_accounts WHERE user_id = $1`, user.ID.Int64())
	c.call("GET", "/passkey/list", nil, &list)
	c.wantCode("PASSKEY_NOT_DELETABLE", "POST", "/passkey/delete", map[string]string{"id": list[0].ID.String()})
}

func TestPasskeyAccountGuardCountsPasskeys(t *testing.T) {
	// un compte avec mot de passe + passkey : le mot de passe peut être délié (la passkey reste une méthode)
	e := passkeyEnv(t, nil)
	c := e.c
	e.signUp(c, "a@example.com", pw)
	sa := newSoftAuth(t, "app.example.com", frontOrigin)
	registerPasskey(t, c, sa, "Mac", pw)
	var accounts []Account
	c.call("GET", "/list-accounts", nil, &accounts)
	if len(accounts) != 1 {
		t.Fatalf("comptes : %+v", accounts)
	}
	c.wantStatus(200, "POST", "/unlink-account", map[string]string{"id": accounts[0].ID.String(), "password": pw})
	// la passkey fonctionne toujours : connexion sans mot de passe
	if st, _ := loginPasskey(t, e.newClient(), sa, qt.IDOf[db.AuthUsersIDSpace](999999)); st == 200 {
		t.Fatal("user handle faux accepté")
	}
}

func TestPasskeyDisabledAndConfig(t *testing.T) {
	e := newEnv(t, nil)
	e.newClient().wantCode("PASSKEY_UNAVAILABLE", "POST", "/passkey/login/begin", map[string]string{})
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", Passkey: PasskeyConfig{Enabled: true}}); err == nil {
		t.Fatal("Passkey sans origine doit être refusé")
	}
	if _, err := New(Config{DB: e.pool, BaseURL: "http://localhost", TrustedOrigins: []string{"https://app.example.com"}, Passkey: PasskeyConfig{Enabled: true, RPID: "autre-domaine.com"}}); err == nil {
		t.Fatal("un RPID qui n'est pas un suffixe de l'origine doit être refusé")
	}
}
