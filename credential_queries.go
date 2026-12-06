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
type userWithHashRow struct {
	ID               UserID
	Name             string
	Email            qt.Null[string]
	EmailVerified    bool
	Image            qt.Null[string]
	CreatedAt        time.Time
	UpdatedAt        time.Time
	TwoFactorEnabled bool
	PhoneNumber      qt.Null[string]
	PasswordHash     string
}

func (r userWithHashRow) toUser() User {
	return User{
		ID:               r.ID,
		Name:             r.Name,
		Email:            r.Email.Ptr(),
		EmailVerified:    r.EmailVerified,
		Image:            r.Image.Ptr(),
		CreatedAt:        r.CreatedAt,
		UpdatedAt:        r.UpdatedAt,
		TwoFactorEnabled: r.TwoFactorEnabled,
		PhoneNumber:      r.PhoneNumber.Ptr(),
	}
}

// Création atomique de l'utilisateur et de son compte "credential".
func (a *Auth) dbInsertUserWithPassword(ctx context.Context, name, email, passwordHash string) (User, error) {
	u := db.AuthUsers
	acc := db.AuthAccounts
	var out User
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		row, err := queryOne[userRow](ctx, tx, a.dialect,
			q.InsertInto(u).
				Row(u.Name.To(name), u.Email.To(qt.Some(email))).
				Returning(userReturningCols(u)...))
		if err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(acc).
				Row(
					acc.UserID.To(row.ID),
					acc.ProviderID.To("credential"),
					acc.AccountID.To(row.ID.String()),
					acc.PasswordHash.To(qt.Some(passwordHash)),
				)); err != nil {
			return err
		}
		out = row.toUser()
		return nil
	})
	return out, err
}

// dbCredentialByEmail renvoie l'utilisateur et son hash. pgx.ErrNoRows si l'email n'existe pas
// ou n'a pas de compte email+mot de passe.
func (a *Auth) dbCredentialByEmail(ctx context.Context, email string) (User, string, error) {
	u := db.AuthUsers.As("u")
	acc := db.AuthAccounts.As("a")
	row, err := queryOne[userWithHashRow](ctx, a.db, a.dialect,
		q.Select(
			u.ID, u.Name, u.Email, u.EmailVerified, u.Image, u.CreatedAt, u.UpdatedAt, u.TwoFactorEnabled, u.PhoneNumber,
			q.Coalesce(acc.PasswordHash, ""),
		).
			From(u).
			Join(acc).On(q.And(acc.UserID.EqX(u.ID), acc.ProviderID.Eq("credential"))).
			Where(u.Email.Eq(qt.Some(email))))
	if err != nil {
		return User{}, "", err
	}
	return row.toUser(), row.PasswordHash, nil
}

func (a *Auth) dbCredentialHash(ctx context.Context, userID UserID) (string, error) {
	acc := db.AuthAccounts
	return queryOne[string](ctx, a.db, a.dialect,
		q.Select(q.Coalesce(acc.PasswordHash, "")).
			From(acc).
			Where(acc.UserID.Eq(userID), acc.ProviderID.Eq("credential")))
}

func (a *Auth) dbSetCredentialHash(ctx context.Context, userID UserID, hash string) error {
	acc := db.AuthAccounts
	_, err := a.exec(ctx,
		q.Update(acc).
			Set(acc.PasswordHash.To(qt.Some(hash)), acc.UpdatedAt.ToX(pg.Now())).
			Where(acc.UserID.Eq(userID), acc.ProviderID.Eq("credential")))
	return err
}
