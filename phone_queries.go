package authgo

import (
	"context"
	"time"
)

const phoneMaxAttempts = 5

// dbReserveSMS enregistre un envoi seulement si les plafonds ne sont pas atteints (une seule requête).
func (a *Auth) dbReserveSMS(ctx context.Context, userID, phone, purpose string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		INSERT INTO auth_sms_log (user_id, phone, purpose)
		SELECT $1::text, $2::text, $3::text
		WHERE (SELECT count(*) FROM auth_sms_log WHERE user_id = $1 AND created_at > now() - interval '1 hour') < $4
		  AND (SELECT count(*) FROM auth_sms_log WHERE phone = $2 AND created_at > now() - interval '1 day') < $5`,
		userID, phone, purpose, a.cfg.SMS.MaxPerUserPerHour, a.cfg.SMS.MaxPerPhonePerDay)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// dbReplaceVerificationData : comme dbReplaceVerification, avec des données associées (ici le numéro).
func (a *Auth) dbReplaceVerificationData(ctx context.Context, userID, kind, tokenHash, data string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		WITH d AS (DELETE FROM auth_verifications WHERE user_id = $2 AND kind = $3)
		INSERT INTO auth_verifications (id, user_id, kind, token_hash, data, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		randomID(), userID, kind, tokenHash, data, expiresAt)
	return err
}

// dbPhoneVerifyAttempt compte une tentative et renvoie le hash attendu et le numéro en attente.
// pgx.ErrNoRows : aucune vérification en cours, expirée ou épuisée (5 essais).
func (a *Auth) dbPhoneVerifyAttempt(ctx context.Context, userID string) (codeHash, phone string, err error) {
	var data *string
	err = a.db.QueryRow(ctx, `
		UPDATE auth_verifications SET attempts = attempts + 1
		WHERE user_id = $1 AND kind = 'phone_verify' AND expires_at > now() AND attempts < $2
		RETURNING token_hash, data`, userID, phoneMaxAttempts).Scan(&codeHash, &data)
	return codeHash, deref(data), err
}

func (a *Auth) dbDeleteVerificationKind(ctx context.Context, userID, kind string) error {
	_, err := a.db.Exec(ctx, `DELETE FROM auth_verifications WHERE user_id = $1 AND kind = $2`, userID, kind)
	return err
}

func (a *Auth) dbSetPhone(ctx context.Context, userID string, phone *string) error {
	_, err := a.db.Exec(ctx, `UPDATE auth_users SET phone_number = $2, updated_at = now() WHERE id = $1`, userID, phone)
	return err
}
