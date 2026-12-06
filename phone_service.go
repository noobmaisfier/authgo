package authgo

import (
	"context"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/qlx/qt"
)

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

// normalizePhone accepte « +221 77 123-45-67 » et renvoie « +221771234567 » (E.164 : + puis 8 à 15 chiffres).
func normalizePhone(s string) (string, error) {
	s = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "").Replace(strings.TrimSpace(s))
	if !e164.MatchString(s) {
		return "", ErrInvalidPhone
	}
	return s, nil
}

func maskPhone(p string) string {
	if len(p) <= 6 {
		return p
	}
	return p[:4] + strings.Repeat("*", len(p)-6) + p[len(p)-2:]
}

// maskEmail : « alice@example.com » -> « a***@example.com » ; une partie locale d'1 caractère est entièrement masquée.
func maskEmail(e string) string {
	at := strings.LastIndex(e, "@")
	if at < 0 {
		return e
	}
	if at <= 1 {
		return "***" + e[at:]
	}
	return e[:1] + "***" + e[at:]
}

// reserveSMS applique les plafonds (par utilisateur / heure et par numéro / jour) avant tout envoi.
func (a *Auth) reserveSMS(ctx context.Context, userID qt.Null[UserID], phone, purpose, ip string) error {
	ok, err := a.dbReserveSMS(ctx, userID, phone, purpose, ip)
	if err != nil {
		return err
	}
	if !ok {
		return ErrSMSRateLimited
	}
	return nil
}

// smsChannel : "" donne le canal par défaut (le premier de SMS.Channels) ; sinon il doit être autorisé.
func (a *Auth) smsChannel(requested string) (string, error) {
	if requested == "" {
		return a.cfg.SMS.Channels[0], nil
	}
	for _, c := range a.cfg.SMS.Channels {
		if c == requested {
			return c, nil
		}
	}
	return "", ErrInvalidChannel
}

func (a *Auth) sendSMS(m SMSMessage) {
	send := a.cfg.SMS.Send
	a.async("envoi SMS", func(ctx context.Context) error { return send(ctx, m) })
}

// phoneSendCode envoie un code de vérification au numéro demandé. Le numéro n'est enregistré sur le
// compte qu'une fois le code saisi : un SMS non vérifié ne sert jamais de canal 2FA.
func (a *Auth) phoneSendCode(ctx context.Context, user User, rawPhone, rawChannel string) error {
	if a.cfg.SMS.Send == nil {
		return ErrSMSUnavailable
	}
	phone, err := normalizePhone(rawPhone)
	if err != nil {
		return err
	}
	channel, err := a.smsChannel(rawChannel)
	if err != nil {
		return err
	}
	if err := a.reserveSMS(ctx, qt.Some(user.ID), phone, "verify", ""); err != nil {
		return err
	}
	code, err := randomOTP()
	if err != nil {
		return err
	}
	exp := a.cfg.SMS.CodeExpiresIn
	if err := a.dbReplaceVerificationData(ctx, user.ID, kindPhoneVerify, hashToken(code), phone, time.Now().Add(exp)); err != nil {
		return err
	}
	a.sendSMS(SMSMessage{User: user, Phone: phone, Code: code, Purpose: "verify_phone", Channel: channel, ExpiresIn: exp})
	return nil
}

func (a *Auth) phoneVerify(ctx context.Context, user User, code string) error {
	hash, phone, err := a.dbPhoneVerifyAttempt(ctx, user.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidPhoneCode
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashToken(strings.ReplaceAll(code, " ", "")))) != 1 {
		return ErrInvalidPhoneCode
	}
	if err := a.dbSetPhone(ctx, user.ID, &phone); err != nil {
		if isUniqueViolation(err) {
			return ErrPhoneInUse
		}
		return err
	}
	return a.dbDeleteVerificationKind(ctx, user.ID, kindPhoneVerify)
}

func (a *Auth) phoneRemove(ctx context.Context, user User) error {
	if a.cfg.PhoneLogin.Enabled {
		// Le numéro est une méthode de connexion : on ne le retire pas s'il est la dernière.
		others, err := a.dbHasOtherLoginMethod(ctx, user.ID, a.cfg.MagicLink.Send != nil)
		if err != nil {
			return err
		}
		if !others {
			return ErrLastLoginMethod
		}
	}
	if err := a.dbDeleteVerificationKind(ctx, user.ID, kindPhoneVerify); err != nil {
		return err
	}
	return a.dbSetPhone(ctx, user.ID, nil)
}
