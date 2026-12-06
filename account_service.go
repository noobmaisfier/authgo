package authgo

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// frontLink : lien vers une page de ton front avec ?token=... (callbackURL de confiance, sinon {origine}/{defaultPath}).
func (a *Auth) frontLink(callbackURL, defaultPath, token string) string {
	base := callbackURL
	if base == "" {
		base = a.frontURL + defaultPath
	}
	return addQuery(base, "token", token)
}

// ---------- changement d'email ----------

func (a *Auth) changeEmail(ctx context.Context, user User, req changeEmailRequest) error {
	send := a.cfg.EmailAndPassword.SendChangeEmailVerification
	if send == nil {
		return ErrEmailNotConfigured
	}
	newEmail, err := normalizeEmail(req.NewEmail)
	if err != nil {
		return err
	}
	if user.Email != nil && *user.Email == newEmail {
		return ErrSameEmail
	}
	callback, err := a.checkCallbackURL(req.CallbackURL)
	if err != nil {
		return err
	}
	taken, err := a.dbEmailTaken(ctx, newEmail, user.ID)
	if err != nil {
		return err
	}
	if taken {
		return ErrUserAlreadyExists
	}

	raw, hash := newToken()
	exp := time.Now().Add(a.cfg.EmailAndPassword.ChangeEmailTokenExpiresIn)
	if err := a.dbReplaceVerificationData(ctx, user.ID, kindChangeEmail, hash, newEmail, exp); err != nil {
		return err
	}
	link := a.frontLink(callback, "/change-email", raw)
	a.async("envoi changement d'email", func(ctx context.Context) error {
		return send(ctx, ChangeEmailPayload{User: user, NewEmail: newEmail, URL: link, Token: raw})
	})
	return nil
}

// confirmChangeEmail adopte le nouvel email. Le jeton suffit (pas de session) : il a été envoyé à la nouvelle adresse.
func (a *Auth) confirmChangeEmail(ctx context.Context, token string) (User, error) {
	if token == "" {
		return User{}, ErrInvalidToken
	}
	userID, newEmail, err := a.dbConsumeVerificationData(ctx, hashToken(token), kindChangeEmail)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrInvalidToken
	}
	if err != nil {
		return User{}, err
	}
	old, err := a.dbApplyEmailChange(ctx, userID, newEmail)
	if isUniqueViolation(err) {
		return User{}, ErrUserAlreadyExists
	}
	if err != nil {
		return User{}, err
	}
	user, err := a.dbUserByID(ctx, userID)
	if err != nil {
		return User{}, err
	}
	if send := a.cfg.EmailAndPassword.SendEmailChangedNotice; send != nil && old != nil {
		oldEmail := *old
		a.async("notification de changement d'email", func(ctx context.Context) error {
			return send(ctx, EmailChangedPayload{User: user, OldEmail: oldEmail, NewEmail: newEmail})
		})
	}
	return user, nil
}

// ---------- suppression de compte ----------

func (a *Auth) beforeUserDelete(ctx context.Context, u User) error {
	h := a.cfg.Hooks.BeforeUserDelete
	if h == nil {
		return nil
	}
	err := h(ctx, u)
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	a.log.Info("authgo: suppression de compte refusée par le hook", "user", u.ID, "err", err)
	return ErrUserDeletionRejected
}

// deleteUser : hook de refus, révocation chez les fournisseurs (au mieux), suppression en cascade, hook final.
func (a *Auth) deleteUser(ctx context.Context, user User) error {
	if err := a.beforeUserDelete(ctx, user); err != nil {
		return err
	}
	if accounts, err := a.dbAccountsWithTokens(ctx, user.ID); err != nil {
		a.log.Warn("authgo: lecture des tokens avant suppression", "user", user.ID, "err", err)
	} else {
		for _, acc := range accounts {
			if _, err := a.revokeStored(ctx, acc.ProviderID, acc.Tokens); err != nil {
				a.log.Warn("authgo: révocation chez le fournisseur avant suppression", "provider", acc.ProviderID, "user", user.ID, "err", err)
			}
		}
	}
	n, err := a.dbDeleteUser(ctx, user.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUnauthorized // déjà supprimé
	}
	if h := a.cfg.Hooks.OnUserDeleted; h != nil {
		if err := h(ctx, user); err != nil {
			a.log.Error("authgo: hook OnUserDeleted", "user", user.ID, "err", err)
		}
	}
	return nil
}

// DeleteUser supprime un utilisateur sans demander son mot de passe (support, administration, conformité).
// Hooks.BeforeUserDelete et Hooks.OnUserDeleted s'appliquent comme pour une suppression par l'utilisateur.
func (a *Auth) DeleteUser(ctx context.Context, userID string) error {
	user, err := a.dbUserByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return a.deleteUser(ctx, user)
}

func (a *Auth) requestDeleteAccount(w http.ResponseWriter, ctx context.Context, sd *SessionData, req deleteAccountRequest) (deleteAccountResponse, error) {
	user := sd.User
	if err := a.checkPasswordIfAny(ctx, user.ID, req.Password); err != nil {
		return deleteAccountResponse{}, err
	}
	if send := a.cfg.Account.SendDeleteConfirmation; send != nil && user.Email != nil {
		// Refus d'avance si le hook s'oppose déjà à la suppression : inutile d'envoyer un lien qui échouera.
		// (Le hook sera rappelé à la confirmation : l'état du compte a pu changer entre-temps.)
		if err := a.beforeUserDelete(ctx, user); err != nil {
			return deleteAccountResponse{}, err
		}
		callback, err := a.checkCallbackURL(req.CallbackURL)
		if err != nil {
			return deleteAccountResponse{}, err
		}
		raw, hash := newToken()
		exp := a.cfg.Account.DeleteTokenExpiresIn
		if err := a.dbReplaceVerification(ctx, user.ID, kindDeleteAccount, hash, time.Now().Add(exp)); err != nil {
			return deleteAccountResponse{}, err
		}
		link := a.frontLink(callback, "/delete-account", raw)
		a.async("envoi de la confirmation de suppression", func(ctx context.Context) error {
			return send(ctx, DeleteAccountPayload{User: user, URL: link, Token: raw, ExpiresIn: exp})
		})
		return deleteAccountResponse{Status: true, ConfirmationSent: true}, nil
	}

	// Suppression immédiate. Avec un mot de passe, il vient d'être vérifié ; sans mot de passe (compte OAuth, passkey,
	// téléphone), on exige une session récente : une session volée depuis longtemps ne suffit pas.
	if _, err := a.dbCredentialHash(ctx, user.ID); errors.Is(err, pgx.ErrNoRows) {
		if time.Since(sd.Session.CreatedAt) > a.cfg.Account.FreshSessionAge {
			return deleteAccountResponse{}, ErrSessionNotFresh
		}
	} else if err != nil {
		return deleteAccountResponse{}, err
	}
	if err := a.deleteUser(ctx, user); err != nil {
		return deleteAccountResponse{}, err
	}
	a.clearSessionCookie(w)
	return deleteAccountResponse{Status: true, Deleted: true}, nil
}

func (a *Auth) confirmDeleteAccount(w http.ResponseWriter, ctx context.Context, token string) error {
	if token == "" {
		return ErrInvalidToken
	}
	userID, _, err := a.dbConsumeVerificationData(ctx, hashToken(token), kindDeleteAccount)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidToken
	}
	if err != nil {
		return err
	}
	user, err := a.dbUserByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidToken
	}
	if err != nil {
		return err
	}
	if err := a.deleteUser(ctx, user); err != nil {
		return err
	}
	a.clearSessionCookie(w)
	return nil
}

// ---------- export ----------

// ExportUserData rassemble ce qu'authgo conserve sur l'utilisateur (voir UserExport) plus, si Hooks.ExportData est
// défini, les données de ton produit. Aucun secret n'est inclus.
func (a *Auth) ExportUserData(ctx context.Context, userID string) (UserExport, error) {
	user, err := a.dbUserByID(ctx, userID)
	if err != nil {
		return UserExport{}, err
	}
	exp := UserExport{ExportedAt: time.Now().UTC(), User: user}
	if exp.Accounts, err = a.dbListAccounts(ctx, userID); err != nil {
		return UserExport{}, err
	}
	if exp.Sessions, err = a.dbListSessions(ctx, userID); err != nil {
		return UserExport{}, err
	}
	rows, err := a.dbPasskeysByUser(ctx, userID)
	if err != nil {
		return UserExport{}, err
	}
	exp.Passkeys = make([]Passkey, 0, len(rows))
	for _, r := range rows {
		pk, err := toPasskey(r)
		if err != nil {
			return UserExport{}, err
		}
		exp.Passkeys = append(exp.Passkeys, pk)
	}
	backup, devices, err := a.dbTwoFactorStats(ctx, userID)
	if err != nil {
		return UserExport{}, err
	}
	exp.TwoFactor = TwoFactorExport{Enabled: user.TwoFactorEnabled, BackupCodesRemaining: backup, TrustedDevices: devices}
	if exp.Messages, err = a.dbMessageLog(ctx, userID); err != nil {
		return UserExport{}, err
	}
	if h := a.cfg.Hooks.ExportData; h != nil {
		if exp.App, err = h(ctx, userID); err != nil {
			return UserExport{}, err
		}
	}
	return exp, nil
}
