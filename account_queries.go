package authgo

import (
	"context"
	"time"
)

func (a *Auth) dbEmailTaken(ctx context.Context, email, exceptUserID string) (bool, error) {
	var taken bool
	err := a.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM auth_users WHERE email = $1 AND id <> $2)`, email, exceptUserID).Scan(&taken)
	return taken, err
}

// dbConsumeVerificationData : usage unique, avec les données associées. pgx.ErrNoRows si invalide ou expiré.
func (a *Auth) dbConsumeVerificationData(ctx context.Context, tokenHash, kind string) (userID, data string, err error) {
	var d *string
	err = a.db.QueryRow(ctx, `
		DELETE FROM auth_verifications
		WHERE token_hash = $1 AND kind = $2 AND expires_at > now()
		RETURNING user_id, data`, tokenHash, kind).Scan(&userID, &d)
	return userID, deref(d), err
}

// dbApplyEmailChange adopte le nouvel email (vérifié) et renvoie l'ancien (nil s'il n'y en avait pas), en une seule
// requête. Elle supprime aussi les liens de reset et de vérification en attente : ils partaient vers l'ancienne
// adresse et ne doivent plus pouvoir servir. Violation d'unicité si l'email a été pris entre-temps.
func (a *Auth) dbApplyEmailChange(ctx context.Context, userID, newEmail string) (*string, error) {
	var old *string
	err := a.db.QueryRow(ctx, `
		WITH old AS (SELECT email FROM auth_users WHERE id = $1 FOR UPDATE),
		     d AS (DELETE FROM auth_verifications WHERE user_id = $1 AND kind IN ('reset_password', 'verify_email'))
		UPDATE auth_users u SET email = $2, email_verified = true, updated_at = now()
		FROM old WHERE u.id = $1
		RETURNING old.email`, userID, newEmail).Scan(&old)
	return old, err
}

// dbDeleteUser supprime l'utilisateur ; les sessions, comptes, passkeys, secrets 2FA, jetons... partent en cascade.
func (a *Auth) dbDeleteUser(ctx context.Context, userID string) (int64, error) {
	tag, err := a.db.Exec(ctx, `DELETE FROM auth_users WHERE id = $1`, userID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type accountTokens struct {
	ProviderID string
	Tokens     storedTokens
}

// dbAccountsWithTokens : les comptes fournisseurs de l'utilisateur pour lesquels des tokens sont stockés.
func (a *Auth) dbAccountsWithTokens(ctx context.Context, userID string) ([]accountTokens, error) {
	rows, err := a.db.Query(ctx, `
		SELECT provider_id, account_id, access_token_enc, refresh_token_enc, access_token_expires_at, scope
		FROM auth_accounts
		WHERE user_id = $1 AND (access_token_enc IS NOT NULL OR refresh_token_enc IS NOT NULL)`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []accountTokens
	for rows.Next() {
		var r accountTokens
		var scope *string
		if err := rows.Scan(&r.ProviderID, &r.Tokens.AccountID, &r.Tokens.AccessEnc, &r.Tokens.RefreshEnc, &r.Tokens.ExpiresAt, &scope); err != nil {
			return nil, err
		}
		r.Tokens.Scope = deref(scope)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (a *Auth) dbTwoFactorStats(ctx context.Context, userID string) (backupCodes, trustedDevices int, err error) {
	err = a.db.QueryRow(ctx, `
		SELECT COALESCE((SELECT cardinality(backup_codes_hash) FROM auth_two_factor WHERE user_id = $1), 0),
		       (SELECT count(*) FROM auth_verifications WHERE user_id = $1 AND kind = 'trusted_device' AND expires_at > now())`,
		userID).Scan(&backupCodes, &trustedDevices)
	return
}

func (a *Auth) dbMessageLog(ctx context.Context, userID string) ([]ExportedMessage, error) {
	rows, err := a.db.Query(ctx, `SELECT purpose, created_at FROM auth_sms_log WHERE user_id = $1 ORDER BY created_at DESC LIMIT 200`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExportedMessage{}
	for rows.Next() {
		var m ExportedMessage
		var at time.Time
		if err := rows.Scan(&m.Purpose, &at); err != nil {
			return nil, err
		}
		m.SentAt = at
		out = append(out, m)
	}
	return out, rows.Err()
}
