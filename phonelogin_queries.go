package authgo

import (
	"context"
	"time"
)

func (a *Auth) dbUserByPhone(ctx context.Context, phone string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `SELECT `+userCols+` FROM auth_users WHERE phone_number = $1`, phone))
}

// dbPhoneCodeUpsert : un seul code valide par numéro ; un nouvel envoi remet les essais à zéro.
func (a *Auth) dbPhoneCodeUpsert(ctx context.Context, phone, codeHash string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_phone_codes (phone, code_hash, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (phone) DO UPDATE
		SET code_hash = EXCLUDED.code_hash, expires_at = EXCLUDED.expires_at, attempts = 0, created_at = now()`,
		phone, codeHash, expiresAt)
	return err
}

// dbPhoneCodeAttempt compte une tentative et renvoie le hash attendu. pgx.ErrNoRows : pas de code en cours,
// expiré ou épuisé (5 essais).
func (a *Auth) dbPhoneCodeAttempt(ctx context.Context, phone string) (string, error) {
	var h string
	err := a.db.QueryRow(ctx, `
		UPDATE auth_phone_codes SET attempts = attempts + 1
		WHERE phone = $1 AND expires_at > now() AND attempts < $2
		RETURNING code_hash`, phone, phoneMaxAttempts).Scan(&h)
	return h, err
}

// dbPhoneCodeConsume : consomme le code de façon atomique, pour qu'un même code ne serve qu'une fois même si
// deux vérifications arrivent en même temps.
func (a *Auth) dbPhoneCodeConsume(ctx context.Context, phone, codeHash string) (bool, error) {
	tag, err := a.db.Exec(ctx, `DELETE FROM auth_phone_codes WHERE phone = $1 AND code_hash = $2 AND expires_at > now()`, phone, codeHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// dbInsertPhoneUser : compte créé par téléphone, sans email.
func (a *Auth) dbInsertPhoneUser(ctx context.Context, id, name, phone string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `
		INSERT INTO auth_users (id, name, phone_number) VALUES ($1, $2, $3)
		RETURNING `+userCols, id, name, phone))
}
