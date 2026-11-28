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

// dbConsumeResetPassword, en une seule requête atomique : consomme le token, change le
// mot de passe et révoque toutes les sessions. pgx.ErrNoRows si le token est invalide/expiré.
func (a *Auth) dbConsumeResetPassword(ctx context.Context, tokenHash, newPasswordHash string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `
		WITH t AS (
			DELETE FROM auth_verifications
			WHERE token_hash = $1 AND kind = 'reset_password' AND expires_at > now()
			RETURNING user_id
		), a AS (
			UPDATE auth_accounts SET password_hash = $2::text, updated_at = now()
			WHERE provider_id = 'credential' AND user_id IN (SELECT user_id FROM t)
			RETURNING user_id
		), s AS (
			DELETE FROM auth_sessions WHERE user_id IN (SELECT user_id FROM a)
		), td AS (
			DELETE FROM auth_verifications
			WHERE kind = 'trusted_device' AND user_id IN (SELECT user_id FROM a)
		)
		SELECT user_id FROM a`, tokenHash, newPasswordHash).Scan(&userID)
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
