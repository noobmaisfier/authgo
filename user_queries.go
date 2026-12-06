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
	pUserNullEmail = q.NewParam[qt.Null[string]]()
	pUserID        = q.NewParam[UserID]()

	qUserByEmail = func() pgxexec.Static1[userRow, qt.Null[string]] {
		u := db.AuthUsers
		return pgxexec.NewStatic1[userRow](
			q.Dialect{Version: q.PG18},
			q.Tagged("user_by_email",
				q.Select(userSelectCols(u)...).From(u).Where(u.Email.EqX(pUserNullEmail))),
			pUserNullEmail,
		)
	}()

	qUserByID = func() pgxexec.Static1[userRow, UserID] {
		u := db.AuthUsers
		return pgxexec.NewStatic1[userRow](
			q.Dialect{Version: q.PG18},
			q.Tagged("user_by_id",
				q.Select(userSelectCols(u)...).From(u).Where(u.ID.EqX(pUserID))),
			pUserID,
		)
	}()
)

//qlx:row
type userRow struct {
	ID               UserID
	Name             string
	Email            qt.Null[string]
	EmailVerified    bool
	Image            qt.Null[string]
	CreatedAt        time.Time
	UpdatedAt        time.Time
	TwoFactorEnabled bool
	PhoneNumber      qt.Null[string]
}

func (r userRow) toUser() User {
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

func userSelectCols(u db.AuthUsersT) []q.Selectable {
	return []q.Selectable{
		u.ID, u.Name, u.Email, u.EmailVerified, u.Image,
		u.CreatedAt, u.UpdatedAt, u.TwoFactorEnabled, u.PhoneNumber,
	}
}

func userReturningCols(u db.AuthUsersT) []q.ReturningItem {
	return []q.ReturningItem{
		u.ID, u.Name, u.Email, u.EmailVerified, u.Image,
		u.CreatedAt, u.UpdatedAt, u.TwoFactorEnabled, u.PhoneNumber,
	}
}

func (a *Auth) dbUserByEmail(ctx context.Context, email string) (User, error) {
	row, err := qUserByEmail.One(ctx, a.db, qt.Some(email))
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}

func (a *Auth) dbUserByID(ctx context.Context, id UserID) (User, error) {
	row, err := qUserByID.One(ctx, a.db, id)
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}

func (a *Auth) dbUpdateUser(ctx context.Context, id UserID, name, image *string) (User, error) {
	u := db.AuthUsers
	var nameOpt qt.Opt[string]
	if name != nil {
		nameOpt = qt.Of(*name)
	}
	var imageOpt qt.Opt[qt.Null[string]]
	if image != nil {
		if *image == "" {
			imageOpt = qt.Of(qt.None[string]())
		} else {
			imageOpt = qt.Of(qt.Some(*image))
		}
	}
	row, err := queryOne[userRow](ctx, a.db, a.dialect,
		q.Update(u).
			Set(
				u.Name.ToIf(nameOpt),
				u.Image.ToIf(imageOpt),
				u.UpdatedAt.ToX(pg.Now()),
			).
			Where(u.ID.Eq(id)).
			Returning(userReturningCols(u)...))
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}
