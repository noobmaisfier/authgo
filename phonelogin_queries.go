package authgo

import (
	"context"
	"time"

	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/qt"
)

func (a *Auth) dbUserByPhone(ctx context.Context, phone string) (User, error) {
	u := db.AuthUsers
	row, err := queryOne[userRow](ctx, a.db, a.dialect,
		q.Select(userSelectCols(u)...).From(u).Where(u.PhoneNumber.Eq(qt.Some(phone))))
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}

// dbPhoneCodeUpsert : un seul code valide par numéro ; un nouvel envoi remet les essais à zéro.
func (a *Auth) dbPhoneCodeUpsert(ctx context.Context, phone, codeHash string, expiresAt time.Time) error {
	pc := db.AuthPhoneCodes
	_, err := a.exec(ctx,
		q.InsertInto(pc).
			Row(
				pc.Phone.To(phone),
				pc.CodeHash.To(codeHash),
				pc.ExpiresAt.To(expiresAt),
			).
			OnConflict(pc.Phone).
			DoUpdate(
				pc.CodeHash.ToX(pc.CodeHash.Excluded()),
				pc.ExpiresAt.ToX(pc.ExpiresAt.Excluded()),
				pc.Attempts.To(0),
				pc.CreatedAt.ToX(pg.Now()),
			))
	return err
}

// dbPhoneCodeAttempt compte une tentative et renvoie le hash attendu. pgx.ErrNoRows : pas de code en cours,
// expiré ou épuisé (5 essais).
func (a *Auth) dbPhoneCodeAttempt(ctx context.Context, phone string) (string, error) {
	pc := db.AuthPhoneCodes
	return queryOne[string](ctx, a.db, a.dialect,
		q.Update(pc).
			Set(pc.Attempts.ToX(pc.Attempts.Add(1))).
			Where(pc.Phone.Eq(phone), pc.ExpiresAt.GtX(pg.Now()), pc.Attempts.Lt(phoneMaxAttempts)).
			Returning(pc.CodeHash))
}

// dbPhoneCodeConsume : consomme le code de façon atomique.
func (a *Auth) dbPhoneCodeConsume(ctx context.Context, phone, codeHash string) (bool, error) {
	pc := db.AuthPhoneCodes
	tag, err := a.exec(ctx,
		q.DeleteFrom(pc).
			Where(pc.Phone.Eq(phone), pc.CodeHash.Eq(codeHash), pc.ExpiresAt.GtX(pg.Now())))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// dbInsertPhoneUser : compte créé par téléphone, sans email.
func (a *Auth) dbInsertPhoneUser(ctx context.Context, name, phone string) (User, error) {
	u := db.AuthUsers
	row, err := queryOne[userRow](ctx, a.db, a.dialect,
		q.InsertInto(u).
			Row(
				u.Name.To(name),
				u.PhoneNumber.To(qt.Some(phone)),
			).
			Returning(userReturningCols(u)...))
	if err != nil {
		return User{}, err
	}
	return row.toUser(), nil
}
