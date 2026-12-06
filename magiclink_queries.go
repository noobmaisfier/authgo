package authgo

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/qt"
)

//qlx:row
type magicLinkRow struct {
	Email string
	Name  qt.Null[string]
}

// dbMagicLinkRecent : un lien a-t-il déjà été envoyé à cette adresse dans la fenêtre de délai minimal ?
func (a *Auth) dbMagicLinkRecent(ctx context.Context, email string, within time.Duration) (bool, error) {
	ml := db.AuthMagicLinks
	cutoff := time.Now().Add(-within)
	return queryOne[bool](ctx, a.db, a.dialect,
		q.Select(q.Test(q.Exists(
			q.Select(q.Val(1)).From(ml).Where(ml.Email.Eq(email), ml.CreatedAt.Gt(cutoff)),
		))))
}

// dbReplaceMagicLink : un seul lien valide par adresse (le nouveau remplace l'ancien).
func (a *Auth) dbReplaceMagicLink(ctx context.Context, email, tokenHash string, name *string, expiresAt time.Time) error {
	ml := db.AuthMagicLinks
	return a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(ml).Where(ml.Email.Eq(email))); err != nil {
			return err
		}
		_, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(ml).Row(
				ml.TokenHash.To(tokenHash),
				ml.Email.To(email),
				ml.Name.To(qt.FromPtr(name)),
				ml.ExpiresAt.To(expiresAt),
			))
		return err
	})
}

// dbConsumeMagicLink : usage unique. pgx.ErrNoRows si le lien est inconnu ou expiré.
func (a *Auth) dbConsumeMagicLink(ctx context.Context, tokenHash string) (email string, name *string, err error) {
	ml := db.AuthMagicLinks
	row, err := queryOne[magicLinkRow](ctx, a.db, a.dialect,
		q.DeleteFrom(ml).
			Where(ml.TokenHash.Eq(tokenHash), ml.ExpiresAt.GtX(pg.Now())).
			Returning(ml.Email, ml.Name))
	if err != nil {
		return "", nil, err
	}
	return row.Email, row.Name.Ptr(), nil
}

// dbInsertVerifiedEmailUser : compte créé par un lien magique (l'email est prouvé par le clic).
func (a *Auth) dbInsertVerifiedEmailUser(ctx context.Context, name, email string) (User, error) {
	u := db.AuthUsers
	row, err := queryOne[userRow](ctx, a.db, a.dialect,
		q.InsertInto(u).
			Row(
				u.Name.To(name),
				u.Email.To(qt.Some(email)),
				u.EmailVerified.To(true),
			).
			Returning(userReturningCols(u)...))
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}
