package authgo

import (
	"context"
	"time"
)

const twoFactorMaxAttempts = 5

func (a *Auth) dbUpsertTwoFactor(ctx context.Context, userID, secretEnc string, backupHashes []string) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_two_factor (user_id, secret_enc, backup_codes_hash)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE
		SET secret_enc = EXCLUDED.secret_enc, backup_codes_hash = EXCLUDED.backup_codes_hash,
		    last_step = 0, created_at = now()`, userID, secretEnc, backupHashes)
	return err
}

// dbTwoFactor : pgx.ErrNoRows si la 2FA n'a pas été initialisée.
func (a *Auth) dbTwoFactor(ctx context.Context, userID string) (secretEnc string, lastStep int64, err error) {
	err = a.db.QueryRow(ctx, `SELECT secret_enc, last_step FROM auth_two_factor WHERE user_id = $1`, userID).
		Scan(&secretEnc, &lastStep)
	return
}

// dbAdvanceTOTPStep n'avance que si le pas est strictement supérieur : un code ne sert qu'une fois.
func (a *Auth) dbAdvanceTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	tag, err := a.db.Exec(ctx, `UPDATE auth_two_factor SET last_step = $2 WHERE user_id = $1 AND last_step < $2`, userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbSetTwoFactorEnabled(ctx context.Context, userID string, enabled bool) error {
	_, err := a.db.Exec(ctx, `UPDATE auth_users SET two_factor_enabled = $2, updated_at = now() WHERE id = $1`, userID, enabled)
	return err
}

func (a *Auth) dbDeleteTwoFactor(ctx context.Context, userID string) error {
	_, err := a.db.Exec(ctx, `
		WITH d AS (DELETE FROM auth_two_factor WHERE user_id = $1),
		     td AS (DELETE FROM auth_verifications WHERE user_id = $1 AND kind = 'trusted_device')
		UPDATE auth_users SET two_factor_enabled = false, updated_at = now() WHERE id = $1`, userID)
	return err
}

func (a *Auth) dbSetBackupCodes(ctx context.Context, userID string, hashes []string) error {
	_, err := a.db.Exec(ctx, `UPDATE auth_two_factor SET backup_codes_hash = $2 WHERE user_id = $1`, userID, hashes)
	return err
}

// dbConsumeBackupCode retire le code du tableau, atomiquement : usage unique.
func (a *Auth) dbConsumeBackupCode(ctx context.Context, userID, codeHash string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE auth_two_factor SET backup_codes_hash = array_remove(backup_codes_hash, $2::text)
		WHERE user_id = $1 AND $2::text = ANY(backup_codes_hash)`, userID, codeHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbInsertVerification(ctx context.Context, userID, kind, tokenHash string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_verifications (id, user_id, kind, token_hash, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		randomID(), userID, kind, tokenHash, expiresAt)
	return err
}

// dbAttemptTwoFactorChallenge compte une tentative et renvoie l'utilisateur du challenge.
// pgx.ErrNoRows si le challenge est inconnu, expiré ou épuisé (5 essais max).
func (a *Auth) dbAttemptTwoFactorChallenge(ctx context.Context, tokenHash string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `
		UPDATE auth_verifications SET attempts = attempts + 1
		WHERE token_hash = $1 AND kind = 'two_factor' AND expires_at > now() AND attempts < $2
		RETURNING user_id`, tokenHash, twoFactorMaxAttempts).Scan(&userID)
	return userID, err
}

// dbIsTrustedDevice : ce jeton est-il un appareil de confiance valide de cet utilisateur ?
func (a *Auth) dbIsTrustedDevice(ctx context.Context, userID, tokenHash string) (bool, error) {
	var ok bool
	err := a.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM auth_verifications
			WHERE token_hash = $1 AND kind = 'trusted_device' AND user_id = $2 AND expires_at > now()
		)`, tokenHash, userID).Scan(&ok)
	return ok, err
}

// dbChallengeUser : utilisateur d'un challenge 2FA valide, sans compter de tentative.
func (a *Auth) dbChallengeUser(ctx context.Context, tokenHash string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `
		SELECT user_id FROM auth_verifications
		WHERE token_hash = $1 AND kind = 'two_factor' AND expires_at > now() AND attempts < $2`,
		tokenHash, twoFactorMaxAttempts).Scan(&userID)
	return userID, err
}

// dbConsumeOTP : usage unique, atomique.
func (a *Auth) dbConsumeOTP(ctx context.Context, userID, codeHash string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		DELETE FROM auth_verifications
		WHERE user_id = $1 AND kind = 'two_factor_otp' AND token_hash = $2 AND expires_at > now()`, userID, codeHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbDeleteVerificationByHash(ctx context.Context, tokenHash string) error {
	_, err := a.db.Exec(ctx, `DELETE FROM auth_verifications WHERE token_hash = $1`, tokenHash)
	return err
}
