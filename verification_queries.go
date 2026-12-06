package authgo

import (
	"context"
	"time"
)

const (
	kindResetPassword = "reset_password"
	kindVerifyEmail   = "verify_email"
	kindTwoFactor     = "two_factor"
	kindTrustedDevice = "trusted_device"
	kindTwoFactorOTP  = "two_factor_otp"
	kindOAuthTicket   = "oauth_ticket"
	kindChangeEmail   = "change_email"
	kindDeleteAccount = "delete_account"
	kindPhoneVerify   = "phone_verify"
)

// dbReplaceVerification invalide les anciens tokens du même type et en crée un nouveau.
func (a *Auth) dbReplaceVerification(ctx context.Context, userID, kind, tokenHash string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		WITH d AS (DELETE FROM auth_verifications WHERE user_id = $2 AND kind = $3)
		INSERT INTO auth_verifications (id, user_id, kind, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5)`,
		randomID(), userID, kind, tokenHash, expiresAt)
	return err
}

// dbConsumeResetPassword, en une seule requête atomique : consomme le token, définit le mot de passe et révoque
// toutes les sessions. Le lien prouve que l'utilisateur possède l'email : l'email devient vérifié, et le compte
// « mot de passe » est créé s'il n'existe pas (compte créé par OAuth, téléphone ou lien magique, ou dont le mot de
// passe a été retiré parce que l'email n'avait jamais été vérifié). pgx.ErrNoRows si le token est invalide/expiré.
func (a *Auth) dbConsumeResetPassword(ctx context.Context, tokenHash, newPasswordHash string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `
		WITH t AS (
			DELETE FROM auth_verifications
			WHERE token_hash = $1 AND kind = 'reset_password' AND expires_at > now()
			RETURNING user_id
		), u AS (
			UPDATE auth_users SET email_verified = true, updated_at = now()
			WHERE id IN (SELECT user_id FROM t)
		), a AS (
			INSERT INTO auth_accounts (id, user_id, provider_id, account_id, password_hash)
			SELECT $3::text, user_id, 'credential', user_id, $2::text FROM t
			ON CONFLICT (provider_id, account_id)
			DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = now()
			RETURNING user_id
		), s AS (
			DELETE FROM auth_sessions WHERE user_id IN (SELECT user_id FROM a)
		), td AS (
			DELETE FROM auth_verifications
			WHERE kind = 'trusted_device' AND user_id IN (SELECT user_id FROM a)
		)
		SELECT user_id FROM a`, tokenHash, newPasswordHash, randomID()).Scan(&userID)
	return userID, err
}

// dbConsumeVerifyEmail consomme le token et marque l'email comme vérifié.
func (a *Auth) dbConsumeVerifyEmail(ctx context.Context, tokenHash string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `
		WITH t AS (
			DELETE FROM auth_verifications
			WHERE token_hash = $1 AND kind = 'verify_email' AND expires_at > now()
			RETURNING user_id
		)
		UPDATE auth_users SET email_verified = true, updated_at = now()
		WHERE id IN (SELECT user_id FROM t)
		RETURNING id`, tokenHash).Scan(&userID)
	return userID, err
}
