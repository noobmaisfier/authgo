package authgo

import (
	"context"
	"time"
)

// dbMagicLinkRecent : un lien a-t-il déjà été envoyé à cette adresse dans la fenêtre de délai minimal ?
func (a *Auth) dbMagicLinkRecent(ctx context.Context, email string, within time.Duration) (bool, error) {
	var recent bool
	err := a.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM auth_magic_links WHERE email = $1 AND created_at > now() - make_interval(secs => $2::double precision))`,
		email, within.Seconds()).Scan(&recent)
	return recent, err
}

// dbReplaceMagicLink : un seul lien valide par adresse (le nouveau remplace l'ancien).
func (a *Auth) dbReplaceMagicLink(ctx context.Context, email, tokenHash string, name *string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		WITH d AS (DELETE FROM auth_magic_links WHERE email = $1)
		INSERT INTO auth_magic_links (token_hash, email, name, expires_at) VALUES ($2, $1, $3, $4)`,
		email, tokenHash, name, expiresAt)
	return err
}

// dbConsumeMagicLink : usage unique. pgx.ErrNoRows si le lien est inconnu ou expiré.
func (a *Auth) dbConsumeMagicLink(ctx context.Context, tokenHash string) (email string, name *string, err error) {
	err = a.db.QueryRow(ctx, `
		DELETE FROM auth_magic_links WHERE token_hash = $1 AND expires_at > now()
		RETURNING email, name`, tokenHash).Scan(&email, &name)
	return
}

// dbInsertVerifiedEmailUser : compte créé par un lien magique (l'email est prouvé par le clic).
func (a *Auth) dbInsertVerifiedEmailUser(ctx context.Context, id, name, email string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `
		INSERT INTO auth_users (id, name, email, email_verified) VALUES ($1, $2, $3, true)
		RETURNING `+userCols, id, name, email))
}
