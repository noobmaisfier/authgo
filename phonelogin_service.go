package authgo

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/qlx/qt"
)

// phoneLoginSend envoie un code de connexion par SMS ou WhatsApp. Réponse identique que le numéro soit connu ou non
// (pas d'énumération) ; un numéro inconnu ne reçoit rien sauf si AutoSignUp.
func (a *Auth) phoneLoginSend(ctx context.Context, r *http.Request, req phoneLoginSendRequest) error {
	if !a.cfg.PhoneLogin.Enabled {
		return ErrPhoneLoginUnavailable
	}
	phone, err := normalizePhone(req.Phone)
	if err != nil {
		return err
	}
	channel, err := a.smsChannel(req.Channel)
	if err != nil {
		return err
	}
	user, err := a.dbUserByPhone(ctx, phone)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !exists && !a.cfg.PhoneLogin.AutoSignUp {
		return nil
	}

	// Plafonds : par numéro/jour et par IP/heure (l'envoi ne demande aucune authentification : c'est la cible
	// classique du « SMS pumping »), et par utilisateur/heure si le compte existe.
	var uid qt.Null[UserID]
	if exists {
		uid = qt.Some(user.ID)
	}
	if err := a.reserveSMS(ctx, uid, phone, "login", a.clientIP(r)); err != nil {
		return err
	}
	code, err := randomOTP()
	if err != nil {
		return err
	}
	exp := a.cfg.PhoneLogin.CodeExpiresIn
	if err := a.dbPhoneCodeUpsert(ctx, phone, hashToken(code), time.Now().Add(exp)); err != nil {
		return err
	}
	a.sendSMS(SMSMessage{User: user, Phone: phone, Code: code, Purpose: "login", Channel: channel, NewUser: !exists, ExpiresIn: exp})
	return nil
}

// phoneLoginVerify vérifie le code, puis renvoie l'utilisateur (créé si AutoSignUp et inconnu).
func (a *Auth) phoneLoginVerify(ctx context.Context, req phoneLoginVerifyRequest) (user User, isNew bool, err error) {
	if !a.cfg.PhoneLogin.Enabled {
		return User{}, false, ErrPhoneLoginUnavailable
	}
	phone, err := normalizePhone(req.Phone)
	if err != nil {
		return User{}, false, err
	}
	// Validé avant de toucher au code : un nom invalide ne doit pas consommer un bon code ni une tentative.
	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) > 100 {
		return User{}, false, ErrInvalidName
	}
	want, err := a.dbPhoneCodeAttempt(ctx, phone)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, ErrInvalidPhoneCode
	}
	if err != nil {
		return User{}, false, err
	}
	got := hashToken(strings.ReplaceAll(req.Code, " ", ""))
	if subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		return User{}, false, ErrInvalidPhoneCode
	}
	if ok, err := a.dbPhoneCodeConsume(ctx, phone, got); err != nil {
		return User{}, false, err
	} else if !ok {
		return User{}, false, ErrInvalidPhoneCode // consommé en parallèle par une autre vérification
	}

	user, err = a.dbUserByPhone(ctx, phone)
	if err == nil {
		return user, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, err
	}
	if !a.cfg.PhoneLogin.AutoSignUp {
		return User{}, false, ErrInvalidPhoneCode
	}

	if name == "" {
		name = "Client " + phone[len(phone)-4:]
	}
	if err := a.beforeUserCreate(ctx, UserDraft{Phone: phone, Name: name, Method: "phone"}); err != nil {
		return User{}, false, err
	}
	user, err = a.dbInsertPhoneUser(ctx, name, phone)
	if isUniqueViolation(err) { // créé entre-temps : on s'y connecte
		user, err = a.dbUserByPhone(ctx, phone)
		return user, false, err
	}
	if err != nil {
		return User{}, false, err
	}
	if h := a.cfg.Hooks.OnUserCreated; h != nil {
		if err := h(ctx, user); err != nil {
			a.log.Error("authgo: hook OnUserCreated", "user", user.ID, "err", err)
		}
	}
	return user, true, nil
}
