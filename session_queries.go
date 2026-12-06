package authgo

import (
	"context"
	"time"

	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/pgxexec"
	"github.com/noobmaisfier/qlx/qt"
)

var (
	pSessionTokenHash = q.NewParam[string]()
	pSessionID        = q.NewParam[SessionID]()
	pSessionExpiresAt = q.NewParam[time.Time]()

	qSessionByTokenHash = func() pgxexec.Static1[sessionWithUserRow, string] {
		s := db.AuthSessions.As("s")
		u := db.AuthUsers.As("u")
		return pgxexec.NewStatic1[sessionWithUserRow](
			q.Dialect{Version: q.PG18},
			q.Tagged("session_by_token_hash",
				q.Select(
					s.ID, s.UserID, s.ExpiresAt, s.IPAddress, s.UserAgent, s.CreatedAt, s.UpdatedAt,
					u.ID.As("uid"), u.Name, u.Email, u.EmailVerified, u.Image,
					u.CreatedAt.As("u_created_at"), u.UpdatedAt.As("u_updated_at"),
					u.TwoFactorEnabled, u.PhoneNumber,
				).
					From(s).
					Join(u).On(u.ID.EqX(s.UserID)).
					Where(s.TokenHash.EqX(pSessionTokenHash))),
			pSessionTokenHash,
		)
	}()

	qTouchSession = func() pgxexec.Static2[struct{}, time.Time, SessionID] {
		s := db.AuthSessions
		return pgxexec.NewStatic2[struct{}](
			q.Dialect{Version: q.PG18},
			q.Tagged("touch_session",
				q.Update(s).
					Set(s.ExpiresAt.ToX(pSessionExpiresAt), s.UpdatedAt.ToX(pg.Now())).
					Where(s.ID.EqX(pSessionID))),
			pSessionExpiresAt, pSessionID,
		)
	}()

	qDeleteSessionByHash = func() pgxexec.Static1[struct{}, string] {
		s := db.AuthSessions
		return pgxexec.NewStatic1[struct{}](
			q.Dialect{Version: q.PG18},
			q.Tagged("delete_session_by_hash",
				q.DeleteFrom(s).Where(s.TokenHash.EqX(pSessionTokenHash))),
			pSessionTokenHash,
		)
	}()
)

//qlx:row
type sessionRow struct {
	ID        SessionID
	UserID    UserID
	ExpiresAt time.Time
	IPAddress qt.Null[string]
	UserAgent qt.Null[string]
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (r sessionRow) toSession() Session {
	return Session{
		ID:        r.ID,
		UserID:    r.UserID,
		ExpiresAt: r.ExpiresAt,
		IPAddress: r.IPAddress.Ptr(),
		UserAgent: r.UserAgent.Ptr(),
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

//qlx:row
type sessionWithUserRow struct {
	ID               SessionID
	UserID           UserID
	ExpiresAt        time.Time
	IPAddress        qt.Null[string]
	UserAgent        qt.Null[string]
	CreatedAt        time.Time
	UpdatedAt        time.Time
	UID              UserID
	Name             string
	Email            qt.Null[string]
	EmailVerified    bool
	Image            qt.Null[string]
	UCreatedAt       time.Time
	UUpdatedAt       time.Time
	TwoFactorEnabled bool
	PhoneNumber      qt.Null[string]
}

func (a *Auth) dbInsertSession(ctx context.Context, s *Session, tokenHash string) error {
	t := db.AuthSessions
	row, err := queryOne[sessionRow](ctx, a.db, a.dialect,
		q.InsertInto(t).
			Row(
				t.UserID.To(s.UserID),
				t.TokenHash.To(tokenHash),
				t.ExpiresAt.To(s.ExpiresAt),
				t.IPAddress.To(qt.FromPtr(s.IPAddress)),
				t.UserAgent.To(qt.FromPtr(s.UserAgent)),
			).
			Returning(t.ID, t.UserID, t.ExpiresAt, t.IPAddress, t.UserAgent, t.CreatedAt, t.UpdatedAt))
	if err != nil {
		return err
	}
	*s = row.toSession()
	return nil
}

func (a *Auth) dbSessionByTokenHash(ctx context.Context, hash string) (*SessionData, error) {
	row, err := qSessionByTokenHash.One(ctx, a.db, hash)
	if err != nil {
		return nil, err
	}
	return &SessionData{
		Session: Session{
			ID:        row.ID,
			UserID:    row.UserID,
			ExpiresAt: row.ExpiresAt,
			IPAddress: row.IPAddress.Ptr(),
			UserAgent: row.UserAgent.Ptr(),
			CreatedAt: row.CreatedAt,
			UpdatedAt: row.UpdatedAt,
		},
		User: User{
			ID:               row.UID,
			Name:             row.Name,
			Email:            row.Email.Ptr(),
			EmailVerified:    row.EmailVerified,
			Image:            row.Image.Ptr(),
			CreatedAt:        row.UCreatedAt,
			UpdatedAt:        row.UUpdatedAt,
			TwoFactorEnabled: row.TwoFactorEnabled,
			PhoneNumber:      row.PhoneNumber.Ptr(),
		},
	}, nil
}

func (a *Auth) dbTouchSession(ctx context.Context, id SessionID, expiresAt time.Time) error {
	_, err := qTouchSession.Exec(ctx, a.db, expiresAt, id)
	return err
}

func (a *Auth) dbDeleteSessionByHash(ctx context.Context, hash string) error {
	_, err := qDeleteSessionByHash.Exec(ctx, a.db, hash)
	return err
}

func (a *Auth) dbDeleteSession(ctx context.Context, id SessionID, userID UserID) (int64, error) {
	s := db.AuthSessions
	tag, err := a.exec(ctx, q.DeleteFrom(s).Where(s.ID.Eq(id), s.UserID.Eq(userID)))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (a *Auth) dbDeleteOtherSessions(ctx context.Context, userID UserID, keepID SessionID) error {
	s := db.AuthSessions
	_, err := a.exec(ctx, q.DeleteFrom(s).Where(s.UserID.Eq(userID), s.ID.Ne(keepID)))
	return err
}

func (a *Auth) dbListSessions(ctx context.Context, userID UserID) ([]Session, error) {
	s := db.AuthSessions
	rows, err := queryAll[sessionRow](ctx, a.db, a.dialect,
		q.Select(s.ID, s.UserID, s.ExpiresAt, s.IPAddress, s.UserAgent, s.CreatedAt, s.UpdatedAt).
			From(s).
			Where(s.UserID.Eq(userID), s.ExpiresAt.GtX(pg.Now())).
			OrderBy(s.CreatedAt.Desc()))
	if err != nil {
		return nil, err
	}
	out := make([]Session, len(rows))
	for i, r := range rows {
		out[i] = r.toSession()
	}
	return out, nil
}
