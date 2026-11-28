package authgo

import (
	"context"
	"time"
)

func (a *Auth) dbInsertSession(ctx context.Context, s *Session, tokenHash string) error {
	return a.db.QueryRow(ctx, `
		INSERT INTO auth_sessions (id, user_id, token_hash, expires_at, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at, updated_at`,
		s.ID, s.UserID, tokenHash, s.ExpiresAt, s.IPAddress, s.UserAgent,
	).Scan(&s.CreatedAt, &s.UpdatedAt)
}

func (a *Auth) dbSessionByTokenHash(ctx context.Context, hash string) (*SessionData, error) {
	var sd SessionData
	s, u := &sd.Session, &sd.User
	err := a.db.QueryRow(ctx, `
		SELECT s.id, s.user_id, s.expires_at, s.ip_address, s.user_agent, s.created_at, s.updated_at,
		       u.id, u.name, u.email, u.email_verified, u.image, u.created_at, u.updated_at, u.two_factor_enabled, u.phone_number
		FROM auth_sessions s
		JOIN auth_users u ON u.id = s.user_id
		WHERE s.token_hash = $1`, hash,
	).Scan(&s.ID, &s.UserID, &s.ExpiresAt, &s.IPAddress, &s.UserAgent, &s.CreatedAt, &s.UpdatedAt,
		&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.CreatedAt, &u.UpdatedAt, &u.TwoFactorEnabled, &u.PhoneNumber)
	if err != nil {
		return nil, err
	}
	return &sd, nil
}

func (a *Auth) dbTouchSession(ctx context.Context, id string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `UPDATE auth_sessions SET expires_at = $2, updated_at = now() WHERE id = $1`, id, expiresAt)
	return err
}

func (a *Auth) dbDeleteSessionByHash(ctx context.Context, hash string) error {
	_, err := a.db.Exec(ctx, `DELETE FROM auth_sessions WHERE token_hash = $1`, hash)
	return err
}

func (a *Auth) dbDeleteSession(ctx context.Context, id, userID string) (int64, error) {
	tag, err := a.db.Exec(ctx, `DELETE FROM auth_sessions WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (a *Auth) dbDeleteOtherSessions(ctx context.Context, userID, keepID string) error {
	_, err := a.db.Exec(ctx, `DELETE FROM auth_sessions WHERE user_id = $1 AND id <> $2`, userID, keepID)
	return err
}

func (a *Auth) dbListSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := a.db.Query(ctx, `
		SELECT id, user_id, expires_at, ip_address, user_agent, created_at, updated_at
		FROM auth_sessions
		WHERE user_id = $1 AND expires_at > now()
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Session{}
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.ID, &s.UserID, &s.ExpiresAt, &s.IPAddress, &s.UserAgent, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
