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
type verificationDataRow struct {
	UserID UserID
	Data   qt.Null[string]
}

//qlx:row
type accountTokensRow struct {
	ProviderID string
	AccountID  string
	AccessEnc  qt.Null[string]
	RefreshEnc qt.Null[string]
	ExpiresAt  qt.Null[time.Time]
	Scope      qt.Null[string]
}

//qlx:row
type messageLogRow struct {
	Purpose string
	SentAt  time.Time
}

func (a *Auth) dbEmailTaken(ctx context.Context, email string, exceptUserID UserID) (bool, error) {
	u := db.AuthUsers
	return queryOne[bool](ctx, a.db, a.dialect,
		q.Select(q.Test(q.Exists(
			q.Select(q.Val(1)).From(u).Where(u.Email.Eq(qt.Some(email)), u.ID.Ne(exceptUserID)),
		))))
}

// dbConsumeVerificationData : usage unique, avec les données associées. pgx.ErrNoRows si invalide ou expiré.
func (a *Auth) dbConsumeVerificationData(ctx context.Context, tokenHash, kind string) (userID UserID, data string, err error) {
	v := db.AuthVerifications
	row, err := queryOne[verificationDataRow](ctx, a.db, a.dialect,
		q.DeleteFrom(v).
			Where(v.TokenHash.Eq(tokenHash), v.Kind.Eq(kind), v.ExpiresAt.GtX(pg.Now())).
			Returning(v.UserID, v.Data))
	if err != nil {
		return UserID{}, "", err
	}
	return row.UserID, row.Data.V, nil
}

// dbApplyEmailChange adopte le nouvel email (vérifié) et renvoie l'ancien (nil s'il n'y en avait pas).
func (a *Auth) dbApplyEmailChange(ctx context.Context, userID UserID, newEmail string) (*string, error) {
	u := db.AuthUsers
	v := db.AuthVerifications
	var old *string
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		prev, err := queryOne[qt.Null[string]](ctx, tx, a.dialect,
			q.Select(u.Email).From(u).Where(u.ID.Eq(userID)).ForUpdate())
		if err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(v).Where(v.UserID.Eq(userID), v.Kind.In(kindResetPassword, kindVerifyEmail))); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.Update(u).
				Set(u.Email.To(qt.Some(newEmail)), u.EmailVerified.To(true), u.UpdatedAt.ToX(pg.Now())).
				Where(u.ID.Eq(userID))); err != nil {
			return err
		}
		old = prev.Ptr()
		return nil
	})
	return old, err
}

// dbDeleteUser supprime l'utilisateur ; les sessions, comptes, passkeys, secrets 2FA, jetons... partent en cascade.
func (a *Auth) dbDeleteUser(ctx context.Context, userID UserID) (int64, error) {
	u := db.AuthUsers
	tag, err := a.exec(ctx, q.DeleteFrom(u).Where(u.ID.Eq(userID)))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type accountTokens struct {
	ProviderID string
	Tokens     storedTokens
}

// dbAccountsWithTokens : les comptes fournisseurs de l'utilisateur pour lesquels des tokens sont stockés.
func (a *Auth) dbAccountsWithTokens(ctx context.Context, userID UserID) ([]accountTokens, error) {
	acc := db.AuthAccounts
	rows, err := queryAll[accountTokensRow](ctx, a.db, a.dialect,
		q.Select(acc.ProviderID, acc.AccountID, acc.AccessTokenEnc, acc.RefreshTokenEnc, acc.AccessTokenExpiresAt, acc.Scope).
			From(acc).
			Where(acc.UserID.Eq(userID), q.Or(acc.AccessTokenEnc.IsNotNull(), acc.RefreshTokenEnc.IsNotNull())))
	if err != nil {
		return nil, err
	}
	out := make([]accountTokens, len(rows))
	for i, r := range rows {
		out[i] = accountTokens{
			ProviderID: r.ProviderID,
			Tokens: storedTokens{
				AccountID:  r.AccountID,
				AccessEnc:  r.AccessEnc.Ptr(),
				RefreshEnc: r.RefreshEnc.Ptr(),
				ExpiresAt:  r.ExpiresAt.Ptr(),
				Scope:      r.Scope.V,
			},
		}
	}
	return out, nil
}

func (a *Auth) dbTwoFactorStats(ctx context.Context, userID UserID) (backupCodes, trustedDevices int, err error) {
	tf := db.AuthTwoFactor
	v := db.AuthVerifications
	bcOpt, err := queryMaybe[int32](ctx, a.db, a.dialect,
		q.Select(tf.BackupCodesHash.Cardinality()).From(tf).Where(tf.UserID.Eq(userID)))
	if err != nil {
		return 0, 0, err
	}
	td, err := queryOne[int64](ctx, a.db, a.dialect,
		q.Select(q.CountAll()).From(v).Where(
			v.UserID.Eq(userID),
			v.Kind.Eq(kindTrustedDevice),
			v.ExpiresAt.GtX(pg.Now()),
		))
	if err != nil {
		return 0, 0, err
	}
	return int(bcOpt.V), int(td), nil
}

func (a *Auth) dbMessageLog(ctx context.Context, userID UserID) ([]ExportedMessage, error) {
	s := db.AuthSmsLog
	rows, err := queryAll[messageLogRow](ctx, a.db, a.dialect,
		q.Select(s.Purpose, s.CreatedAt).
			From(s).
			Where(s.UserID.Eq(qt.Some(userID))).
			OrderBy(s.CreatedAt.Desc()).
			Limit(200))
	if err != nil {
		return nil, err
	}
	out := make([]ExportedMessage, len(rows))
	for i, r := range rows {
		out[i] = ExportedMessage{Purpose: r.Purpose, SentAt: r.SentAt}
	}
	return out, nil
}
