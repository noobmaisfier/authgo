package authgo

import "context"

const userCols = `id, name, email, email_verified, image, created_at, updated_at, two_factor_enabled, phone_number`

func scanUser(row scanner) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.CreatedAt, &u.UpdatedAt, &u.TwoFactorEnabled, &u.PhoneNumber)
	return u, err
}

func (a *Auth) dbUserByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `SELECT `+userCols+` FROM auth_users WHERE email = $1`, email))
}

func (a *Auth) dbUserByID(ctx context.Context, id string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `SELECT `+userCols+` FROM auth_users WHERE id = $1`, id))
}

func (a *Auth) dbUpdateUser(ctx context.Context, id string, name, image *string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `
		UPDATE auth_users
		SET name  = COALESCE($2::text, name),
		    image = CASE WHEN $3::text IS NULL THEN image ELSE NULLIF($3::text, '') END,
		    updated_at = now()
		WHERE id = $1
		RETURNING `+userCols, id, name, image))
}
