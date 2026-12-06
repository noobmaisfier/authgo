package authgo

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/qlx/qt"
)

const (
	passkeyChallengeTTL          = 5 * time.Minute
	challengeKindPasskeyRegister = "register"
	challengeKindPasskeyLogin    = "login"
)

func (a *Auth) requirePasskey() error {
	if a.wa == nil {
		return ErrPasskeyUnavailable
	}
	return nil
}

// waUser adapte un utilisateur authgo à l'interface webauthn.User.
type waUser struct {
	id      []byte
	name    string
	display string
	creds   []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.display }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (a *Auth) loadWAUser(ctx context.Context, u User) (*waUser, error) {
	rows, err := a.dbPasskeysByUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	wu := &waUser{id: []byte(u.ID.String()), name: firstNonEmpty(deref(u.Email), deref(u.PhoneNumber), u.Name), display: u.Name}
	for _, r := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(r.Credential, &c); err != nil {
			return nil, err
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, nil
}

func toPasskey(r passkeyRow) (Passkey, error) {
	var c webauthn.Credential
	if err := json.Unmarshal(r.Credential, &c); err != nil {
		return Passkey{}, err
	}
	device := "singleDevice"
	if c.Flags.BackupEligible {
		device = "multiDevice"
	}
	return Passkey{ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, DeviceType: device, BackedUp: c.Flags.BackupState}, nil
}

func (a *Auth) passkeyRegisterBegin(ctx context.Context, user User, name string) (passkeyBeginResponse, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if utf8.RuneCountInString(name) > 100 {
		return passkeyBeginResponse{}, ErrInvalidName
	}
	wu, err := a.loadWAUser(ctx, user)
	if err != nil {
		return passkeyBeginResponse{}, err
	}
	creation, session, err := a.wa.BeginRegistration(wu,
		// Passkey = identifiant découvrable (connexion sans saisir d'email) + vérification de l'utilisateur
		// (biométrie / code) : possession + inhérence/connaissance, donc déjà multi-facteur.
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
	)
	if err != nil {
		return passkeyBeginResponse{}, err
	}
	return a.storeWAChallenge(ctx, challengeKindPasskeyRegister, qt.Some(user.ID), name, session, creation)
}

func (a *Auth) storeWAChallenge(ctx context.Context, kind string, userID qt.Null[UserID], name string, session *webauthn.SessionData, options any) (passkeyBeginResponse, error) {
	raw, err := json.Marshal(session)
	if err != nil {
		return passkeyBeginResponse{}, err
	}
	id, hash := newToken()
	if err := a.dbInsertWAChallenge(ctx, hash, kind, userID, name, raw, time.Now().Add(passkeyChallengeTTL)); err != nil {
		return passkeyBeginResponse{}, err
	}
	return passkeyBeginResponse{ChallengeID: id, Options: options}, nil
}

func (a *Auth) loadWASession(ctx context.Context, challengeID, kind string) (webauthn.SessionData, qt.Null[UserID], string, error) {
	var session webauthn.SessionData
	raw, userID, name, err := a.dbConsumeWAChallenge(ctx, hashToken(challengeID), kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return session, qt.None[UserID](), "", ErrPasskeyChallengeExpired
	}
	if err != nil {
		return session, qt.None[UserID](), "", err
	}
	if err := json.Unmarshal(raw, &session); err != nil {
		return session, qt.None[UserID](), "", err
	}
	return session, userID, name, nil
}

func (a *Auth) passkeyRegisterFinish(ctx context.Context, user User, req passkeyFinishRequest) (Passkey, error) {
	session, userID, name, err := a.loadWASession(ctx, req.ChallengeID, challengeKindPasskeyRegister)
	if err != nil {
		return Passkey{}, err
	}
	if userID.IsNull() || userID.V != user.ID { // le défi appartient à un autre utilisateur
		return Passkey{}, ErrPasskeyChallengeExpired
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		a.log.Warn("authgo: réponse passkey illisible", "err", err)
		return Passkey{}, ErrInvalidPasskeyResponse
	}
	wu, err := a.loadWAUser(ctx, user)
	if err != nil {
		return Passkey{}, err
	}
	cred, err := a.wa.CreateCredential(wu, session, parsed)
	if err != nil {
		a.log.Warn("authgo: enregistrement passkey refusé", "user", user.ID, "err", err)
		return Passkey{}, ErrInvalidPasskeyResponse
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return Passkey{}, err
	}
	id, err := a.dbInsertPasskey(ctx, user.ID, name, cred.ID, raw)
	if err != nil {
		if isUniqueViolation(err) {
			return Passkey{}, ErrInvalidPasskeyResponse // credential déjà enregistré
		}
		return Passkey{}, err
	}
	return toPasskey(passkeyRow{ID: id, Name: name, Credential: raw, CreatedAt: time.Now()})
}

func (a *Auth) passkeyLoginBegin(ctx context.Context) (passkeyBeginResponse, error) {
	assertion, session, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return passkeyBeginResponse{}, err
	}
	return a.storeWAChallenge(ctx, challengeKindPasskeyLogin, qt.None[UserID](), "", session, assertion)
}

// passkeyLoginFinish vérifie l'assertion (signature, origine, rpId, challenge, compteur) et renvoie l'utilisateur.
func (a *Auth) passkeyLoginFinish(ctx context.Context, req passkeyFinishRequest) (User, error) {
	session, _, _, err := a.loadWASession(ctx, req.ChallengeID, challengeKindPasskeyLogin)
	if err != nil {
		return User{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		a.log.Warn("authgo: assertion passkey illisible", "err", err)
		return User{}, ErrInvalidPasskeyResponse
	}

	var owner User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		userID, err := a.dbPasskeyOwner(ctx, rawID)
		if err != nil {
			return nil, err
		}
		if string(userHandle) != userID.String() { // le user handle de l'authenticator doit correspondre au propriétaire
			return nil, errors.New("user handle incohérent")
		}
		if owner, err = a.dbUserByID(ctx, userID); err != nil {
			return nil, err
		}
		return a.loadWAUser(ctx, owner)
	}
	_, cred, err := a.wa.ValidatePasskeyLogin(handler, session, parsed)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			a.log.Warn("authgo: connexion passkey refusée", "err", err)
		}
		return User{}, ErrPasskeyNotRecognized
	}
	if cred.Authenticator.CloneWarning {
		// Le compteur n'a pas progressé : la clé a peut-être été clonée.
		a.log.Warn("authgo: passkey possiblement clonée", "user", owner.ID)
		return User{}, ErrPasskeyCloneDetected
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return User{}, err
	}
	if err := a.dbTouchPasskey(ctx, cred.ID, raw); err != nil {
		return User{}, err
	}
	if a.cfg.EmailAndPassword.RequireEmailVerification && !owner.EmailVerified {
		return User{}, ErrEmailNotVerified
	}
	return owner, nil
}

func (a *Auth) startPasskeySession(w http.ResponseWriter, r *http.Request, user User) (authResponse, error) {
	token, err := a.startSession(w, r, user.ID)
	if err != nil {
		return authResponse{}, err
	}
	return authResponse{User: user, Token: token}, nil
}
