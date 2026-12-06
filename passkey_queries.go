package authgo

import (
	"context"
	"time"
)

type passkeyRow struct {
	ID         string
	Name       string
	Credential []byte
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

func (a *Auth) dbInsertWAChallenge(ctx context.Context, idHash, kind, userID, name string, session []byte, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_webauthn_challenges (id_hash, kind, user_id, session, name, expires_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
		idHash, kind, strPtr(userID), session, strPtr(name), expiresAt)
	return err
}

// dbConsumeWAChallenge : usage unique. pgx.ErrNoRows si inconnu, expiré ou d'un autre type.
func (a *Auth) dbConsumeWAChallenge(ctx context.Context, idHash, kind string) (session []byte, userID, name string, err error) {
	var uid, nm *string
	err = a.db.QueryRow(ctx, `
		DELETE FROM auth_webauthn_challenges
		WHERE id_hash = $1 AND kind = $2 AND expires_at > now()
		RETURNING session, user_id, name`, idHash, kind).Scan(&session, &uid, &nm)
	return session, deref(uid), deref(nm), err
}

func (a *Auth) dbPasskeysByUser(ctx context.Context, userID string) ([]passkeyRow, error) {
	rows, err := a.db.Query(ctx, `
		SELECT id, name, credential, created_at, last_used_at
		FROM auth_passkeys WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []passkeyRow{}
	for rows.Next() {
		var p passkeyRow
		if err := rows.Scan(&p.ID, &p.Name, &p.Credential, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// dbPasskeyOwner : pgx.ErrNoRows si l'identifiant de credential est inconnu.
func (a *Auth) dbPasskeyOwner(ctx context.Context, credentialID []byte) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `SELECT user_id FROM auth_passkeys WHERE credential_id = $1`, credentialID).Scan(&userID)
	return userID, err
}

func (a *Auth) dbInsertPasskey(ctx context.Context, id, userID, name string, credentialID, credential []byte) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_passkeys (id, user_id, name, credential_id, credential)
		VALUES ($1, $2, $3, $4, $5::jsonb)`, id, userID, name, credentialID, credential)
	return err
}

// dbTouchPasskey enregistre le compteur et les drapeaux mis à jour après une connexion.
func (a *Auth) dbTouchPasskey(ctx context.Context, credentialID, credential []byte) error {
	_, err := a.db.Exec(ctx, `
		UPDATE auth_passkeys SET credential = $2::jsonb, last_used_at = now() WHERE credential_id = $1`,
		credentialID, credential)
	return err
}

func (a *Auth) dbRenamePasskey(ctx context.Context, id, userID, name string) (int64, error) {
	tag, err := a.db.Exec(ctx, `UPDATE auth_passkeys SET name = $3 WHERE id = $1 AND user_id = $2`, id, userID, name)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// dbDeletePasskey refuse de supprimer la dernière méthode de connexion utilisable.
func (a *Auth) dbDeletePasskey(ctx context.Context, id, userID string, phoneLogin, magicLink bool) (int64, error) {
	tag, err := a.db.Exec(ctx, `
		DELETE FROM auth_passkeys p
		WHERE p.id = $1 AND p.user_id = $2
		  AND (
			EXISTS (SELECT 1 FROM auth_passkeys o WHERE o.user_id = $2 AND o.id <> $1)
			OR EXISTS (
				SELECT 1 FROM auth_accounts a
				WHERE a.user_id = $2 AND (a.provider_id <> 'credential' OR a.password_hash IS NOT NULL)
			)
			OR ($3::boolean AND EXISTS (SELECT 1 FROM auth_users WHERE id = $2 AND phone_number IS NOT NULL))
			OR ($4::boolean AND EXISTS (SELECT 1 FROM auth_users WHERE id = $2 AND email IS NOT NULL))
		  )`, id, userID, phoneLogin, magicLink)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
