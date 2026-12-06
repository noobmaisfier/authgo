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

const (
	kindResetPassword = "reset_password"
	kindVerifyEmail   = "verify_email"
	kindTwoFactor     = "two_factor"
	kindTrustedDevice = "trusted_device"
	kindTwoFactorOTP  = "two_factor_otp"
	kindOAuthTicket   = "oauth_ticket"
	kindChangeEmail   = "change_email"
	kindDeleteAccount = "delete_account"
	kindPhoneVerify   = "phone_verify"
)

// dbReplaceVerification invalide les anciens tokens du même type et en crée un nouveau.
func (a *Auth) dbReplaceVerification(ctx context.Context, userID UserID, kind, tokenHash string, expiresAt time.Time) error {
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
				v.ExpiresAt.To(expiresAt),
			))
		return err
	})
}

// dbConsumeResetPassword consomme le token, définit le mot de passe et révoque toutes les sessions.
func (a *Auth) dbConsumeResetPassword(ctx context.Context, tokenHash, newPasswordHash string) (UserID, error) {
	v := db.AuthVerifications
	u := db.AuthUsers
	acc := db.AuthAccounts
	s := db.AuthSessions
	var userID UserID
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		uid, err := queryOne[UserID](ctx, tx, a.dialect,
			q.DeleteFrom(v).
				Where(v.TokenHash.Eq(tokenHash), v.Kind.Eq(kindResetPassword), v.ExpiresAt.GtX(pg.Now())).
				Returning(v.UserID))
		if err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.Update(u).
				Set(u.EmailVerified.To(true), u.UpdatedAt.ToX(pg.Now())).
				Where(u.ID.Eq(uid))); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(acc).
				Row(
					acc.UserID.To(uid),
					acc.ProviderID.To("credential"),
					acc.AccountID.To(uid.String()),
					acc.PasswordHash.To(qt.Some(newPasswordHash)),
				).
				OnConflict(acc.ProviderID, acc.AccountID).
				DoUpdate(
					acc.PasswordHash.ToX(acc.PasswordHash.Excluded()),
					acc.UpdatedAt.ToX(pg.Now()),
				)); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(s).Where(s.UserID.Eq(uid))); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(v).Where(v.Kind.Eq(kindTrustedDevice), v.UserID.Eq(uid))); err != nil {
			return err
		}
		userID = uid
		return nil
	})
	return userID, err
}

// dbConsumeVerifyEmail consomme le token et marque l'email comme vérifié.
func (a *Auth) dbConsumeVerifyEmail(ctx context.Context, tokenHash string) (UserID, error) {
	v := db.AuthVerifications
	u := db.AuthUsers
	var userID UserID
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		uid, err := queryOne[UserID](ctx, tx, a.dialect,
			q.DeleteFrom(v).
				Where(v.TokenHash.Eq(tokenHash), v.Kind.Eq(kindVerifyEmail), v.ExpiresAt.GtX(pg.Now())).
				Returning(v.UserID))
		if err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.Update(u).
				Set(u.EmailVerified.To(true), u.UpdatedAt.ToX(pg.Now())).
				Where(u.ID.Eq(uid))); err != nil {
			return err
		}
		userID = uid
		return nil
	})
	return userID, err
}

func (a *Auth) dbDeleteTrustedDevices(ctx context.Context, userID UserID) error {
	v := db.AuthVerifications
	_, err := a.exec(ctx,
		q.DeleteFrom(v).Where(v.Kind.Eq(kindTrustedDevice), v.UserID.Eq(userID)))
	return err
}
