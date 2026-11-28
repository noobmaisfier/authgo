package authgo

import "context"

// Création atomique de l'utilisateur et de son compte "credential" (une seule requête).
func (a *Auth) dbInsertUserWithPassword(ctx context.Context, userID, name, email, accountID, passwordHash string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `
		WITH u AS (
			INSERT INTO auth_users (id, name, email) VALUES ($1, $2, $3)
			RETURNING `+userCols+`
		), a AS (
			INSERT INTO auth_accounts (id, user_id, provider_id, account_id, password_hash)
			SELECT $4::text, u.id, 'credential', u.id, $5::text FROM u
		)
		SELECT `+userCols+` FROM u`,
		userID, name, email, accountID, passwordHash))
}

// dbCredentialByEmail renvoie l'utilisateur et son hash. pgx.ErrNoRows si l'email n'existe pas
// ou n'a pas de compte email+mot de passe.
func (a *Auth) dbCredentialByEmail(ctx context.Context, email string) (User, string, error) {
	var u User
	var hash string
	err := a.db.QueryRow(ctx, `
		SELECT u.id, u.name, u.email, u.email_verified, u.image, u.created_at, u.updated_at, u.two_factor_enabled, u.phone_number,
		       COALESCE(a.password_hash, '')
		FROM auth_users u
		JOIN auth_accounts a ON a.user_id = u.id AND a.provider_id = 'credential'
		WHERE u.email = $1`, email,
	).Scan(&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.CreatedAt, &u.UpdatedAt, &u.TwoFactorEnabled, &u.PhoneNumber, &hash)
	return u, hash, err
}

func (a *Auth) dbCredentialHash(ctx context.Context, userID string) (string, error) {
	var hash string
	err := a.db.QueryRow(ctx, `
		SELECT COALESCE(password_hash, '') FROM auth_accounts
		WHERE user_id = $1 AND provider_id = 'credential'`, userID).Scan(&hash)
	return hash, err
}

func (a *Auth) dbSetCredentialHash(ctx context.Context, userID, hash string) error {
	_, err := a.db.Exec(ctx, `
		UPDATE auth_accounts SET password_hash = $2, updated_at = now()
		WHERE user_id = $1 AND provider_id = 'credential'`, userID, hash)
	return err
}
