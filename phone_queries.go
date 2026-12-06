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

const phoneMaxAttempts = 5

//qlx:row
type phoneVerifyRow struct {
	TokenHash string
	Data      qt.Null[string]
}

// dbReserveSMS enregistre un envoi seulement si les plafonds ne sont pas atteints.
func (a *Auth) dbReserveSMS(ctx context.Context, userID qt.Null[UserID], phone, purpose, ip string) (bool, error) {
	s := db.AuthSmsLog
	now := time.Now()
	hourAgo := now.Add(-time.Hour)
	dayAgo := now.Add(-24 * time.Hour)

	var reserved bool
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if !userID.IsNull() {
			n, err := queryOne[int64](ctx, tx, a.dialect,
				q.Select(q.CountAll()).From(s).Where(s.UserID.Eq(userID), s.CreatedAt.Gt(hourAgo)))
			if err != nil {
				return err
			}
			if n >= int64(a.cfg.SMS.MaxPerUserPerHour) {
				return nil
			}
		}
		nPhone, err := queryOne[int64](ctx, tx, a.dialect,
			q.Select(q.CountAll()).From(s).Where(s.Phone.Eq(phone), s.CreatedAt.Gt(dayAgo)))
		if err != nil {
			return err
		}
		if nPhone >= int64(a.cfg.SMS.MaxPerPhonePerDay) {
			return nil
		}
		if ip != "" {
			nIP, err := queryOne[int64](ctx, tx, a.dialect,
				q.Select(q.CountAll()).From(s).Where(s.IP.Eq(qt.Some(ip)), s.CreatedAt.Gt(hourAgo)))
			if err != nil {
				return err
			}
			if nIP >= int64(a.cfg.PhoneLogin.MaxPerIPPerHour) {
				return nil
			}
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(s).Row(
				s.UserID.To(userID),
				s.Phone.To(phone),
				s.Purpose.To(purpose),
				s.IP.To(qt.FromPtr(strPtr(ip))),
			)); err != nil {
			return err
		}
		reserved = true
		return nil
	})
	return reserved, err
}

// dbReplaceVerificationData : comme dbReplaceVerification, avec des données associées (ici le numéro).
func (a *Auth) dbReplaceVerificationData(ctx context.Context, userID UserID, kind, tokenHash, data string, expiresAt time.Time) error {
	v := db.AuthVerifications
	return a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(v).Where(v.UserID.Eq(userID), v.Kind.Eq(kind))); err != nil {
			return err
		}
		_, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(v).Row(
				v.UserID.To(userID),
				v.Kind.To(kind),
				v.TokenHash.To(tokenHash),
				v.Data.To(qt.Some(data)),
				v.ExpiresAt.To(expiresAt),
			))
		return err
	})
}

// dbPhoneVerifyAttempt compte une tentative et renvoie le hash attendu et le numéro en attente.
func (a *Auth) dbPhoneVerifyAttempt(ctx context.Context, userID UserID) (codeHash, phone string, err error) {
	v := db.AuthVerifications
	row, err := queryOne[phoneVerifyRow](ctx, a.db, a.dialect,
		q.Update(v).
			Set(v.Attempts.ToX(v.Attempts.Add(1))).
			Where(v.UserID.Eq(userID), v.Kind.Eq(kindPhoneVerify), v.ExpiresAt.GtX(pg.Now()), v.Attempts.Lt(phoneMaxAttempts)).
			Returning(v.TokenHash, v.Data))
	if err != nil {
		return "", "", err
	}
	return row.TokenHash, row.Data.V, nil
}

func (a *Auth) dbDeleteVerificationKind(ctx context.Context, userID UserID, kind string) error {
	v := db.AuthVerifications
	_, err := a.exec(ctx, q.DeleteFrom(v).Where(v.UserID.Eq(userID), v.Kind.Eq(kind)))
	return err
}

func (a *Auth) dbSetPhone(ctx context.Context, userID UserID, phone *string) error {
	u := db.AuthUsers
	_, err := a.exec(ctx,
		q.Update(u).
			Set(u.PhoneNumber.To(qt.FromPtr(phone)), u.UpdatedAt.ToX(pg.Now())).
			Where(u.ID.Eq(userID)))
	return err
}

// dbHasOtherLoginMethod : l'utilisateur peut-il encore se connecter sans son numéro ?
func (a *Auth) dbHasOtherLoginMethod(ctx context.Context, userID UserID, magicLink bool) (bool, error) {
	acc := db.AuthAccounts
	pk := db.AuthPasskeys
	u := db.AuthUsers
	return queryOne[bool](ctx, a.db, a.dialect,
		q.Select(q.Test(q.Or(
			q.Exists(q.Select(q.Val(1)).From(acc).Where(
				acc.UserID.Eq(userID),
				q.Or(acc.ProviderID.Ne("credential"), acc.PasswordHash.IsNotNull()),
			)),
			q.Exists(q.Select(q.Val(1)).From(pk).Where(pk.UserID.Eq(userID))),
			q.If(magicLink, q.Exists(q.Select(q.Val(1)).From(u).Where(u.ID.Eq(userID), u.Email.IsNotNull()))),
		))))
}
