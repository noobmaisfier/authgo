package authgo

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/jackc/pgx/v5"
)

func (a *Auth) requireEmailPassword() error {
	if a.cfg.EmailAndPassword.Disabled {
		return ErrEmailPasswordUnavailable
	}
	return nil
}

func (a *Auth) handleSignUp(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireEmailPassword(); err != nil {
		return err
	}
	var req signUpRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	callback, err := a.checkCallbackURL(req.CallbackURL)
	if err != nil {
		return err
	}
	user, err := a.signUp(r.Context(), req)
	if err != nil {
		return err
	}

	ep := a.cfg.EmailAndPassword
	if ep.SendVerificationEmail != nil && (ep.RequireEmailVerification || ep.SendVerificationOnSignUp) {
		if err := a.sendVerification(r.Context(), user, callback); err != nil {
			a.log.Error("authgo: envoi de la vérification", "user", user.ID, "err", err)
		}
	}

	res := authResponse{User: user, VerificationRequired: ep.RequireEmailVerification}
	if !ep.RequireEmailVerification && !ep.DisableAutoSignIn {
		if res.Token, err = a.startSession(w, r, user.ID); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

func (a *Auth) handleSignIn(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireEmailPassword(); err != nil {
		return err
	}
	var req signInRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, err := a.signIn(r.Context(), req)
	if err != nil {
		return err
	}
	if need, err := a.needsTwoFactor(r, user); err != nil {
		return err
	} else if need {
		res, err := a.twoFactorChallenge(w, r, user.ID)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	}
	token, err := a.startSession(w, r, user.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, authResponse{User: user, Token: token})
	return nil
}

func (a *Auth) handleChangePassword(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireEmailPassword(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req changePasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.changePassword(r.Context(), sd, req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireEmailPassword(); err != nil {
		return err
	}
	var req requestPasswordResetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.requestPasswordReset(r.Context(), req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) handleResetPassword(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireEmailPassword(); err != nil {
		return err
	}
	var req resetPasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.resetPassword(r.Context(), req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) handleSendVerificationEmail(w http.ResponseWriter, r *http.Request) error {
	var req sendVerificationRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if a.cfg.EmailAndPassword.SendVerificationEmail == nil {
		return ErrEmailNotConfigured
	}
	callback, err := a.checkCallbackURL(req.CallbackURL)
	if err != nil {
		return err
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return err
	}
	user, err := a.dbUserByEmail(r.Context(), email)
	if err == nil && !user.EmailVerified {
		if err := a.sendVerification(r.Context(), user, callback); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true}) // identique si l'email n'existe pas
	return nil
}

// handleVerifyEmail : lien cliqué depuis l'email. Redirige vers callbackURL (si de confiance),
// sinon répond en JSON.
func (a *Auth) handleVerifyEmail(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	callback := q.Get("callbackURL")
	redirect := callback != "" && a.isTrusted(callback)

	_, err := a.dbConsumeVerifyEmail(r.Context(), hashToken(q.Get("token")))
	if errors.Is(err, pgx.ErrNoRows) {
		if redirect {
			a.redirectWith(w, r, callback, "error", ErrInvalidToken.Code)
			return nil
		}
		return ErrInvalidToken
	}
	if err != nil {
		return err
	}
	if redirect {
		http.Redirect(w, r, callback, http.StatusFound)
		return nil
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) redirectWith(w http.ResponseWriter, r *http.Request, target, key, value string) {
	u, err := url.Parse(target)
	if err != nil {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}
