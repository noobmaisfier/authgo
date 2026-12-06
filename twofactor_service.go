package authgo

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/qlx/qt"
)

const twoFactorChallengeTTL = 10 * time.Minute

func (a *Auth) requireTwoFactor() error {
	if !a.cfg.TwoFactor.Enabled {
		return ErrTwoFactorUnavailable
	}
	return nil
}

// checkStepUp exige le mot de passe si le compte en a un ; sinon, si la 2FA est active,
// exige un code TOTP valide. Un compte sans mot de passe ni 2FA n'a rien à saisir.
func (a *Auth) checkStepUp(ctx context.Context, user User, password, code string) error {
	hash, err := a.dbCredentialHash(ctx, user.ID)
	if err == nil {
		if utf8.RuneCountInString(password) > a.cfg.EmailAndPassword.MaxPasswordLength || !verifyPassword(password, hash) {
			return ErrInvalidPassword
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if user.TwoFactorEnabled {
		if !a.cfg.TwoFactor.Enabled {
			return ErrTwoFactorUnavailable
		}
		return a.verifyTOTP(ctx, user.ID, code)
	}
	return nil
}

// checkPasswordOrTOTP exige le mot de passe si le compte en a un ; sinon (compte sans mot de passe),
// exige un code TOTP valide pour empêcher la désactivation de la 2FA sans preuve.
func (a *Auth) checkPasswordOrTOTP(ctx context.Context, userID UserID, password, code string) error {
	hash, err := a.dbCredentialHash(ctx, userID)
	if err == nil {
		if utf8.RuneCountInString(password) > a.cfg.EmailAndPassword.MaxPasswordLength || !verifyPassword(password, hash) {
			return ErrInvalidPassword
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return a.verifyTOTP(ctx, userID, code)
}

func hashAll(codes []string) []string {
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = hashBackupCode(c)
	}
	return out
}

// twoFactorEnable génère secret + codes de secours. La 2FA n'est pas active tant que
// l'utilisateur n'a pas prouvé (confirm) que son application affiche les bons codes.
func (a *Auth) twoFactorEnable(ctx context.Context, user User) (twoFactorSetupResponse, error) {
	if user.TwoFactorEnabled {
		return twoFactorSetupResponse{}, ErrTwoFactorAlreadyEnabled
	}
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return twoFactorSetupResponse{}, err
	}
	enc, err := a.twoFactorKeys.encrypt(strconv.FormatInt(user.ID.Int64(), 10), secret)
	if err != nil {
		return twoFactorSetupResponse{}, err
	}
	codes := generateBackupCodes()
	if err := a.dbUpsertTwoFactor(ctx, user.ID, enc, hashAll(codes)); err != nil {
		return twoFactorSetupResponse{}, err
	}
	b32 := totpSecretString(secret)
	return twoFactorSetupResponse{
		TotpURI:     totpURI(a.cfg.TwoFactor.Issuer, firstNonEmpty(deref(user.Email), deref(user.PhoneNumber), user.Name), b32),
		Secret:      b32,
		BackupCodes: codes,
	}, nil
}

// verifyTOTP vérifie un code et le consomme (anti-rejeu).
func (a *Auth) verifyTOTP(ctx context.Context, userID UserID, code string) error {
	accKey := "totp:" + userID.String()
	if !a.accountLimiter.check(accKey) {
		return ErrTooManyRequests
	}
	enc, last, err := a.dbTwoFactor(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTwoFactorNotSetUp
	}
	if err != nil {
		return err
	}
	secret, _, err := a.twoFactorKeys.decrypt(strconv.FormatInt(userID.Int64(), 10), enc)
	if err != nil {
		return err // clé de chiffrement modifiée ou données corrompues : erreur interne
	}
	step, ok := totpMatch(secret, code, time.Now())
	if !ok || step <= last {
		a.accountLimiter.fail(accKey)
		return ErrInvalidTwoFactorCode
	}
	advanced, err := a.dbAdvanceTOTPStep(ctx, userID, step)
	if err != nil {
		return err
	}
	if !advanced {
		a.accountLimiter.fail(accKey)
		return ErrInvalidTwoFactorCode
	}
	a.accountLimiter.reset(accKey)
	return nil
}

func (a *Auth) twoFactorConfirm(ctx context.Context, user User, code string) error {
	if user.TwoFactorEnabled {
		return ErrTwoFactorAlreadyEnabled
	}
	if err := a.verifyTOTP(ctx, user.ID, code); err != nil {
		return err
	}
	return a.dbSetTwoFactorEnabled(ctx, user.ID, true)
}

func (a *Auth) twoFactorRegenerateBackupCodes(ctx context.Context, user User) ([]string, error) {
	if !user.TwoFactorEnabled {
		return nil, ErrTwoFactorNotSetUp
	}
	codes := generateBackupCodes()
	if err := a.dbSetBackupCodes(ctx, user.ID, hashAll(codes)); err != nil {
		return nil, err
	}
	return codes, nil
}

// needsTwoFactor : le compte a la 2FA et l'appareil n'est pas (ou plus) de confiance.
// Si la fonction est désactivée côté config alors que le compte l'a : true (fail-closed, beginTwoFactor refusera).
func (a *Auth) needsTwoFactor(r *http.Request, user User) (bool, error) {
	if !user.TwoFactorEnabled {
		return false, nil
	}
	if !a.cfg.TwoFactor.Enabled || a.cfg.TwoFactor.DisableTrustedDevices {
		return true, nil
	}
	raw := r.Header.Get("X-Auth-Trusted-Device")
	if raw == "" {
		if c, err := r.Cookie(a.trustedDeviceCookieName); err == nil {
			raw = c.Value
		}
	}
	if raw == "" {
		return true, nil
	}
	trusted, err := a.dbIsTrustedDevice(r.Context(), user.ID, hashToken(raw))
	if err != nil {
		return false, err
	}
	return !trusted, nil
}

// trustDevice enregistre l'appareil : cookie (web) ou jeton renvoyé dans le corps (bearer).
func (a *Auth) trustDevice(w http.ResponseWriter, r *http.Request, userID UserID) (*string, error) {
	if a.cfg.TwoFactor.DisableTrustedDevices {
		return nil, nil
	}
	raw, hash := newToken()
	exp := time.Now().Add(a.cfg.TwoFactor.TrustDeviceExpiresIn)
	if err := a.dbInsertVerification(r.Context(), userID, kindTrustedDevice, hash, exp); err != nil {
		return nil, err
	}
	if r.Header.Get("X-Auth-Bearer") != "" {
		return &raw, nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.trustedDeviceCookieName,
		Value:    raw,
		Path:     "/",
		Domain:   a.cfg.Cookie.Domain,
		Expires:  exp,
		MaxAge:   int(time.Until(exp).Seconds()),
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.cfg.Cookie.SameSite,
	})
	return nil, nil
}

// beginTwoFactor ouvre un challenge (10 min, 5 essais) à la place d'une session.
// Le jeton est posé dans un cookie HttpOnly ; renvoyé aussi pour les clients bearer.
func (a *Auth) beginTwoFactor(w http.ResponseWriter, r *http.Request, userID UserID) (string, error) {
	if !a.cfg.TwoFactor.Enabled {
		// Fail-closed : ne jamais ouvrir de session si un compte a la 2FA et que la fonction est coupée.
		return "", ErrTwoFactorUnavailable
	}
	raw, hash := newToken()
	if err := a.dbInsertVerification(r.Context(), userID, kindTwoFactor, hash, time.Now().Add(twoFactorChallengeTTL)); err != nil {
		return "", err
	}
	if r.Header.Get("X-Auth-Bearer") == "" {
		http.SetCookie(w, &http.Cookie{
			Name:     a.twoFactorCookieName,
			Value:    raw,
			Path:     a.cfg.BasePath + "/two-factor",
			MaxAge:   int(twoFactorChallengeTTL.Seconds()),
			HttpOnly: true,
			Secure:   a.secure,
			SameSite: a.cfg.Cookie.SameSite,
		})
	}
	return raw, nil
}

func (a *Auth) clearTwoFactorCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.twoFactorCookieName,
		Value:    "",
		Path:     a.cfg.BasePath + "/two-factor",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.cfg.Cookie.SameSite,
	})
}

// twoFactorChallenge : réponse standard "2FA requise" pour les connexions password / ID token.
func (a *Auth) twoFactorChallenge(w http.ResponseWriter, r *http.Request, userID UserID) (twoFactorRequiredResponse, error) {
	raw, err := a.beginTwoFactor(w, r, userID)
	if err != nil {
		return twoFactorRequiredResponse{}, err
	}
	res := twoFactorRequiredResponse{TwoFactorRequired: true}
	if r.Header.Get("X-Auth-Bearer") != "" {
		res.TwoFactorToken = &raw
	}
	return res, nil
}

func (a *Auth) challengeToken(r *http.Request, bodyToken string) string {
	if bodyToken != "" {
		return bodyToken
	}
	if c, err := r.Cookie(a.twoFactorCookieName); err == nil {
		return c.Value
	}
	return ""
}

func randomOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// sendTwoFactorOTP envoie un code à usage unique à l'utilisateur du challenge en cours, par email, SMS ou WhatsApp.
// Un nouvel envoi invalide le précédent. Les tentatives restent comptées par le challenge, et les envois par SMS ou
// WhatsApp sont plafonnés (coût, abus). Renvoie la destination masquée.
func (a *Auth) sendTwoFactorOTP(r *http.Request, req twoFactorSendOTPRequest) (string, error) {
	hasEmail := a.cfg.TwoFactor.SendOTP != nil
	hasPhone := a.cfg.SMS.Send != nil
	phoneChannel := false
	switch req.Channel {
	case "", "email":
	case "sms", "whatsapp":
		phoneChannel = true
	default:
		return "", ErrInvalidBody
	}
	if req.Channel == "email" && !hasEmail {
		return "", ErrOTPUnavailable
	}
	if phoneChannel && !hasPhone {
		if !hasEmail {
			return "", ErrOTPUnavailable
		}
		return "", ErrSMSUnavailable
	}
	if req.Channel == "" && !hasEmail && !hasPhone {
		return "", ErrOTPUnavailable
	}
	if phoneChannel {
		if _, err := a.smsChannel(req.Channel); err != nil {
			return "", err
		}
	}

	raw := a.challengeToken(r, req.TwoFactorToken)
	if raw == "" {
		return "", ErrTwoFactorChallengeExpired
	}
	ctx := r.Context()
	userID, err := a.dbChallengeUser(ctx, hashToken(raw))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrTwoFactorChallengeExpired
	}
	if err != nil {
		return "", err
	}
	user, err := a.dbUserByID(ctx, userID)
	if err != nil {
		return "", err
	}

	// Canal par défaut : l'email si on peut l'utiliser, sinon le téléphone (compte créé par téléphone : pas d'email).
	channel := req.Channel
	if channel == "" {
		switch {
		case hasEmail && user.Email != nil:
			channel = "email"
		case hasPhone && user.PhoneNumber != nil:
			channel = a.cfg.SMS.Channels[0]
		case hasEmail:
			channel = "email"
		default:
			channel = a.cfg.SMS.Channels[0]
		}
		phoneChannel = channel != "email"
	}

	if !phoneChannel && user.Email == nil {
		return "", ErrEmailNotSet
	}
	if phoneChannel {
		if user.PhoneNumber == nil {
			return "", ErrPhoneNotSet
		}
		if err := a.reserveSMS(ctx, qt.Some(userID), *user.PhoneNumber, "two_factor", ""); err != nil {
			return "", err
		}
	}

	code, err := randomOTP()
	if err != nil {
		return "", err
	}
	exp := a.cfg.TwoFactor.OTPExpiresIn
	if err := a.dbReplaceVerification(ctx, userID, kindTwoFactorOTP, hashToken(code), time.Now().Add(exp)); err != nil {
		return "", err
	}
	if phoneChannel {
		a.sendSMS(SMSMessage{User: user, Phone: *user.PhoneNumber, Code: code, Purpose: "two_factor", Channel: channel, ExpiresIn: exp})
		return maskPhone(*user.PhoneNumber), nil
	}
	send := a.cfg.TwoFactor.SendOTP
	a.async("envoi du code 2FA", func(ctx context.Context) error {
		return send(ctx, OTPMessage{User: user, Code: code, ExpiresIn: exp})
	})
	return maskEmail(*user.Email), nil
}

// completeTwoFactor valide le code du challenge puis ouvre la session.
func (a *Auth) completeTwoFactor(w http.ResponseWriter, r *http.Request, req twoFactorVerifyRequest) (User, *string, *string, error) {
	ctx := r.Context()
	raw := req.TwoFactorToken
	if raw == "" {
		if c, err := r.Cookie(a.twoFactorCookieName); err == nil {
			raw = c.Value
		}
	}
	if raw == "" {
		return User{}, nil, nil, ErrTwoFactorChallengeExpired
	}
	hash := hashToken(raw)

	userID, err := a.dbAttemptTwoFactorChallenge(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, nil, nil, ErrTwoFactorChallengeExpired
	}
	if err != nil {
		return User{}, nil, nil, err
	}

	if req.OTP {
		if a.cfg.TwoFactor.SendOTP == nil && a.cfg.SMS.Send == nil {
			return User{}, nil, nil, ErrOTPUnavailable
		}
		ok, err := a.dbConsumeOTP(ctx, userID, hashToken(strings.ReplaceAll(req.Code, " ", "")))
		if err != nil {
			return User{}, nil, nil, err
		}
		if !ok {
			return User{}, nil, nil, ErrInvalidTwoFactorCode
		}
	} else if req.Backup {
		ok, err := a.dbConsumeBackupCode(ctx, userID, hashBackupCode(req.Code))
		if err != nil {
			return User{}, nil, nil, err
		}
		if !ok {
			return User{}, nil, nil, ErrInvalidTwoFactorCode
		}
	} else if err := a.verifyTOTP(ctx, userID, req.Code); err != nil {
		return User{}, nil, nil, err
	}

	_ = a.dbDeleteVerificationByHash(ctx, hash)
	a.clearTwoFactorCookie(w)

	user, err := a.dbUserByID(ctx, userID)
	if err != nil {
		return User{}, nil, nil, err
	}
	token, err := a.startSession(w, r, userID)
	if err != nil {
		return User{}, nil, nil, err
	}
	var trusted *string
	if req.TrustDevice {
		if trusted, err = a.trustDevice(w, r, userID); err != nil {
			return User{}, nil, nil, err
		}
	}
	return user, token, trusted, nil
}
