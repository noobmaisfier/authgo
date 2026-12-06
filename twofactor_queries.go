package authgo

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/pgxexec"
)

var (
	pTrustedTokenHash = q.NewParam[string]()

	qIsTrustedDevice = func() pgxexec.Static2[bool, string, UserID] {
		v := db.AuthVerifications
		return pgxexec.NewStatic2[bool](
			q.Dialect{Version: q.PG18},
			q.Tagged("is_trusted_device",
				q.Select(q.Test(q.Exists(
					q.Select(q.Val(1)).From(v).Where(
						v.TokenHash.EqX(pTrustedTokenHash),
						v.Kind.Eq(kindTrustedDevice),
						v.UserID.EqX(pUserID),
						v.ExpiresAt.GtX(pg.Now()),
					),
				)))),
			pTrustedTokenHash, pUserID,
		)
	}()
)

const twoFactorMaxAttempts = 5

//qlx:row
type twoFactorRow struct {
	SecretEnc string
	LastStep  int64
}

func (a *Auth) dbUpsertTwoFactor(ctx context.Context, userID UserID, secretEnc string, backupHashes []string) error {
	tf := db.AuthTwoFactor
	_, err := a.exec(ctx,
		q.InsertInto(tf).
			Row(
				tf.UserID.To(userID),
				tf.SecretEnc.To(secretEnc),
				tf.BackupCodesHash.To(backupHashes),
			).
			OnConflict(tf.UserID).
			DoUpdate(
				tf.SecretEnc.ToX(tf.SecretEnc.Excluded()),
				tf.BackupCodesHash.ToX(tf.BackupCodesHash.Excluded()),
				tf.LastStep.To(0),
				tf.CreatedAt.ToX(pg.Now()),
			))
	return err
}

// dbTwoFactor : pgx.ErrNoRows si la 2FA n'a pas été initialisée.
func (a *Auth) dbTwoFactor(ctx context.Context, userID UserID) (secretEnc string, lastStep int64, err error) {
	tf := db.AuthTwoFactor
	row, err := queryOne[twoFactorRow](ctx, a.db, a.dialect,
		q.Select(tf.SecretEnc, tf.LastStep).From(tf).Where(tf.UserID.Eq(userID)))
	if err != nil {
		return "", 0, err
	}
	return row.SecretEnc, row.LastStep, nil
}

// dbAdvanceTOTPStep n'avance que si le pas est strictement supérieur : un code ne sert qu'une fois.
func (a *Auth) dbAdvanceTOTPStep(ctx context.Context, userID UserID, step int64) (bool, error) {
	tf := db.AuthTwoFactor
	tag, err := a.exec(ctx,
		q.Update(tf).
			Set(tf.LastStep.To(step)).
			Where(tf.UserID.Eq(userID), tf.LastStep.Lt(step)))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbSetTwoFactorEnabled(ctx context.Context, userID UserID, enabled bool) error {
	u := db.AuthUsers
	_, err := a.exec(ctx,
		q.Update(u).
			Set(u.TwoFactorEnabled.To(enabled), u.UpdatedAt.ToX(pg.Now())).
			Where(u.ID.Eq(userID)))
	return err
}

func (a *Auth) dbDeleteTwoFactor(ctx context.Context, userID UserID) error {
	tf := db.AuthTwoFactor
	v := db.AuthVerifications
	u := db.AuthUsers
	return a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := execStmt(ctx, tx, a.dialect, q.DeleteFrom(tf).Where(tf.UserID.Eq(userID))); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect, q.DeleteFrom(v).Where(v.UserID.Eq(userID), v.Kind.Eq(kindTrustedDevice))); err != nil {
			return err
		}
		_, err := execStmt(ctx, tx, a.dialect,
			q.Update(u).Set(u.TwoFactorEnabled.To(false), u.UpdatedAt.ToX(pg.Now())).Where(u.ID.Eq(userID)))
		return err
	})
}

func (a *Auth) dbSetBackupCodes(ctx context.Context, userID UserID, hashes []string) error {
	tf := db.AuthTwoFactor
	_, err := a.exec(ctx,
		q.Update(tf).Set(tf.BackupCodesHash.To(hashes)).Where(tf.UserID.Eq(userID)))
	return err
}

// dbConsumeBackupCode retire le code du tableau, atomiquement : usage unique.
func (a *Auth) dbConsumeBackupCode(ctx context.Context, userID UserID, codeHash string) (bool, error) {
	tf := db.AuthTwoFactor
	tag, err := a.exec(ctx,
		q.Update(tf).
			Set(tf.BackupCodesHash.ToX(
				q.FuncCall[[]string]("pg_catalog", "array_remove", q.Arg(tf.BackupCodesHash), q.Arg(q.Val(codeHash))),
			)).
			Where(tf.UserID.Eq(userID), tf.BackupCodesHash.Has(codeHash)))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbInsertVerification(ctx context.Context, userID UserID, kind, tokenHash string, expiresAt time.Time) error {
	v := db.AuthVerifications
	_, err := a.exec(ctx,
		q.InsertInto(v).Row(
			v.UserID.To(userID),
			v.Kind.To(kind),
			v.TokenHash.To(tokenHash),
			v.ExpiresAt.To(expiresAt),
		))
	return err
}

// dbAttemptTwoFactorChallenge compte une tentative et renvoie l'utilisateur du challenge.
// pgx.ErrNoRows si le challenge est inconnu, expiré ou épuisé (5 essais max).
func (a *Auth) dbAttemptTwoFactorChallenge(ctx context.Context, tokenHash string) (UserID, error) {
	v := db.AuthVerifications
	return queryOne[UserID](ctx, a.db, a.dialect,
		q.Update(v).
			Set(v.Attempts.ToX(v.Attempts.Add(1))).
			Where(v.TokenHash.Eq(tokenHash), v.Kind.Eq(kindTwoFactor), v.ExpiresAt.GtX(pg.Now()), v.Attempts.Lt(twoFactorMaxAttempts)).
			Returning(v.UserID))
}

// dbIsTrustedDevice : ce jeton est-il un appareil de confiance valide de cet utilisateur ?
func (a *Auth) dbIsTrustedDevice(ctx context.Context, userID UserID, tokenHash string) (bool, error) {
	return qIsTrustedDevice.One(ctx, a.db, tokenHash, userID)
}

// dbChallengeUser : utilisateur d'un challenge 2FA valide, sans compter de tentative.
func (a *Auth) dbChallengeUser(ctx context.Context, tokenHash string) (UserID, error) {
	v := db.AuthVerifications
	return queryOne[UserID](ctx, a.db, a.dialect,
		q.Select(v.UserID).From(v).Where(
			v.TokenHash.Eq(tokenHash),
			v.Kind.Eq(kindTwoFactor),
			v.ExpiresAt.GtX(pg.Now()),
			v.Attempts.Lt(twoFactorMaxAttempts),
		))
}

// dbConsumeOTP : usage unique, atomique.
func (a *Auth) dbConsumeOTP(ctx context.Context, userID UserID, codeHash string) (bool, error) {
	v := db.AuthVerifications
	tag, err := a.exec(ctx,
		q.DeleteFrom(v).Where(
			v.UserID.Eq(userID),
			v.Kind.Eq(kindTwoFactorOTP),
			v.TokenHash.Eq(codeHash),
			v.ExpiresAt.GtX(pg.Now()),
		))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbDeleteVerificationByHash(ctx context.Context, tokenHash string) error {
	v := db.AuthVerifications
	_, err := a.exec(ctx, q.DeleteFrom(v).Where(v.TokenHash.Eq(tokenHash)))
	return err
}
