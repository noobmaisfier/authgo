package authgo

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func (a *Auth) beforeUserCreate(ctx context.Context, d UserDraft) error {
	h := a.cfg.Hooks.BeforeUserCreate
	if h == nil {
		return nil
	}
	err := h(ctx, d)
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	a.log.Info("authgo: création de compte refusée par le hook", "email", d.Email, "method", d.Method, "err", err)
	return ErrUserCreationRejected
}

func (a *Auth) validatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < a.cfg.EmailAndPassword.MinPasswordLength {
		return newPasswordTooShort(a.cfg.EmailAndPassword.MinPasswordLength)
	}
	if n > a.cfg.EmailAndPassword.MaxPasswordLength {
		return ErrPasswordTooLong
	}
	return nil
}

// checkCallbackURL : une URL de redirection doit appartenir à une origine de confiance
// (sinon redirection ouverte exploitable pour du phishing).
func (a *Auth) checkCallbackURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if !a.isTrusted(raw) {
		return "", ErrInvalidRedirect
	}
	return raw, nil
}

func (a *Auth) signUp(ctx context.Context, req signUpRequest) (User, error) {
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return User{}, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return User{}, ErrInvalidName
	}
	if err := a.validatePassword(req.Password); err != nil {
		return User{}, err
	}
	if err := a.beforeUserCreate(ctx, UserDraft{Email: email, Name: name, Method: "email"}); err != nil {
		return User{}, err
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		return User{}, err
	}

	user, err := a.dbInsertUserWithPassword(ctx, name, email, hash)
	if isUniqueViolation(err) {
		return User{}, ErrUserAlreadyExists
	}
	if err != nil {
		return User{}, err
	}

	if h := a.cfg.Hooks.OnUserCreated; h != nil {
		if err := h(ctx, user); err != nil {
			a.log.Error("authgo: hook OnUserCreated", "user", user.ID, "err", err)
		}
	}
	return user, nil
}

func (a *Auth) signIn(ctx context.Context, req signInRequest) (User, error) {
	email, err := normalizeEmail(req.Email)
	if err != nil || req.Password == "" || utf8.RuneCountInString(req.Password) > a.cfg.EmailAndPassword.MaxPasswordLength {
		return User{}, ErrInvalidCredentials
	}
	accKey := "signin:" + email
	if !a.accountLimiter.check(accKey) {
		return User{}, ErrTooManyRequests
	}

	user, hash, err := a.dbCredentialByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		verifyPassword(req.Password, a.dummyHash) // même coût que pour un vrai compte
		a.accountLimiter.fail(accKey)
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, err
	}
	if !verifyPassword(req.Password, hash) {
		a.accountLimiter.fail(accKey)
		return User{}, ErrInvalidCredentials
	}
	a.accountLimiter.reset(accKey)

	if a.cfg.EmailAndPassword.RequireEmailVerification && !user.EmailVerified {
		if err := a.sendVerification(ctx, user, ""); err != nil {
			a.log.Error("authgo: envoi de la vérification", "user", user.ID, "err", err)
		}
		return User{}, ErrEmailNotVerified
	}
	return user, nil
}

func (a *Auth) changePassword(ctx context.Context, sd *SessionData, req changePasswordRequest) error {
	accKey := "chpw:" + sd.User.ID.String()
	if !a.accountLimiter.check(accKey) {
		return ErrTooManyRequests
	}
	current, err := a.dbCredentialHash(ctx, sd.User.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidPassword
	}
	if err != nil {
		return err
	}
	if !verifyPassword(req.CurrentPassword, current) {
		a.accountLimiter.fail(accKey)
		return ErrInvalidPassword
	}
	a.accountLimiter.reset(accKey)
	if err := a.validatePassword(req.NewPassword); err != nil {
		return err
	}
	hash, err := hashPassword(req.NewPassword)
	if err != nil {
		return err
	}
	if err := a.dbSetCredentialHash(ctx, sd.User.ID, hash); err != nil {
		return err
	}
	if err := a.dbDeleteTrustedDevices(ctx, sd.User.ID); err != nil {
		return err
	}
	if req.RevokeOtherSessions {
		return a.dbDeleteOtherSessions(ctx, sd.User.ID, sd.Session.ID)
	}
	return nil
}

// requestPasswordReset répond toujours "ok" que l'email existe ou non (pas d'énumération).
func (a *Auth) requestPasswordReset(ctx context.Context, req requestPasswordResetRequest) error {
	send := a.cfg.EmailAndPassword.SendResetPassword
	if send == nil {
		return ErrEmailNotConfigured
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return err
	}
	redirect := req.RedirectTo
	if redirect == "" {
		redirect = a.frontURL + "/reset-password"
	} else if !a.isTrusted(redirect) {
		return ErrInvalidRedirect
	}
	target, err := url.Parse(redirect)
	if err != nil {
		return ErrInvalidRedirect
	}

	user, err := a.dbUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	raw, hash := newToken()
	exp := time.Now().Add(a.cfg.EmailAndPassword.ResetPasswordTokenExpiresIn)
	if err := a.dbReplaceVerification(ctx, user.ID, kindResetPassword, hash, exp); err != nil {
		return err
	}
	q := target.Query()
	q.Set("token", raw)
	target.RawQuery = q.Encode()
	link := target.String()

	a.async("envoi reset password", func(ctx context.Context) error {
		return send(ctx, EmailPayload{User: user, URL: link, Token: raw})
	})
	return nil
}

func (a *Auth) resetPassword(ctx context.Context, req resetPasswordRequest) error {
	if err := a.validatePassword(req.NewPassword); err != nil {
		return err
	}
	if req.Token == "" {
		return ErrInvalidToken
	}
	hash, err := hashPassword(req.NewPassword)
	if err != nil {
		return err
	}
	if _, err := a.dbConsumeResetPassword(ctx, hashToken(req.Token), hash); errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidToken
	} else if err != nil {
		return err
	}
	return nil
}

func (a *Auth) sendVerification(ctx context.Context, user User, callbackURL string) error {
	send := a.cfg.EmailAndPassword.SendVerificationEmail
	if send == nil {
		return ErrEmailNotConfigured
	}
	raw, hash := newToken()
	exp := time.Now().Add(a.cfg.EmailAndPassword.VerificationTokenExpiresIn)
	if err := a.dbReplaceVerification(ctx, user.ID, kindVerifyEmail, hash, exp); err != nil {
		return err
	}
	link := a.apiURL + "/verify-email?token=" + url.QueryEscape(raw)
	if callbackURL != "" {
		link += "&callbackURL=" + url.QueryEscape(callbackURL)
	}
	a.async("envoi vérification email", func(ctx context.Context) error {
		return send(ctx, EmailPayload{User: user, URL: link, Token: raw})
	})
	return nil
}
