package authgo

import (
	"context"
	"time"
)

const phoneMaxAttempts = 5

// dbReserveSMS enregistre un envoi seulement si les plafonds ne sont pas atteints (une seule requête) :
// par utilisateur et par heure (si l'envoi vise un compte), par numéro et par jour, et par adresse IP et par heure
// (si ip est renseignée : envois non authentifiés, sans quoi n'importe qui pourrait faire payer des SMS).
func (a *Auth) dbReserveSMS(ctx context.Context, userID, phone, purpose, ip string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		INSERT INTO auth_sms_log (user_id, phone, purpose, ip)
		SELECT $1::text, $2::text, $3::text, $6::text
		WHERE ($1::text IS NULL OR (SELECT count(*) FROM auth_sms_log WHERE user_id = $1 AND created_at > now() - interval '1 hour') < $4)
		  AND (SELECT count(*) FROM auth_sms_log WHERE phone = $2 AND created_at > now() - interval '1 day') < $5
		  AND ($6::text IS NULL OR (SELECT count(*) FROM auth_sms_log WHERE ip = $6 AND created_at > now() - interval '1 hour') < $7)`,
		strPtr(userID), phone, purpose, a.cfg.SMS.MaxPerUserPerHour, a.cfg.SMS.MaxPerPhonePerDay, strPtr(ip), a.cfg.PhoneLogin.MaxPerIPPerHour)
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

// dbHasOtherLoginMethod : l'utilisateur peut-il encore se connecter sans son numéro ? (mot de passe, fournisseur,
// passkey, ou email si la connexion par lien magique est activée.)
func (a *Auth) dbHasOtherLoginMethod(ctx context.Context, userID string, magicLink bool) (bool, error) {
	var ok bool
	err := a.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM auth_accounts WHERE user_id = $1 AND (provider_id <> 'credential' OR password_hash IS NOT NULL))
		    OR EXISTS (SELECT 1 FROM auth_passkeys WHERE user_id = $1)
		    OR ($2::boolean AND EXISTS (SELECT 1 FROM auth_users WHERE id = $1 AND email IS NOT NULL))`,
		userID, magicLink).Scan(&ok)
	return ok, err
}
