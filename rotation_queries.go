package authgo

import (
	"context"

	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/qt"
)

//qlx:row
type twoFactorSecretRow struct {
	UserID UserID
	Enc    string
}

// dbTwoFactorSecretsPage : page de secrets TOTP, par ordre de user_id (pagination par curseur).
func (a *Auth) dbTwoFactorSecretsPage(ctx context.Context, after UserID, limit int) ([]twoFactorSecretRow, error) {
	tf := db.AuthTwoFactor
	byID := q.KeyAsc(tf.UserID)
	var afterPred q.Pred
	if !after.IsZero() {
		afterPred = q.After(byID.After(after))
	}
	return queryAll[twoFactorSecretRow](ctx, a.db, a.dialect,
		q.Select(tf.UserID, tf.SecretEnc).
			From(tf).
			Where(afterPred).
			OrderBy(q.KeyOrder(byID)...).
			Limit(int64(limit)))
}

// dbReplaceTwoFactorSecret : remplace seulement si la valeur n'a pas changé depuis la lecture.
func (a *Auth) dbReplaceTwoFactorSecret(ctx context.Context, userID UserID, oldEnc, newEnc string) (bool, error) {
	tf := db.AuthTwoFactor
	tag, err := a.exec(ctx,
		q.Update(tf).
			Set(tf.SecretEnc.To(newEnc)).
			Where(tf.UserID.Eq(userID), tf.SecretEnc.Eq(oldEnc)))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

//qlx:row
type tokenSecretRow struct {
	ID         AccountID
	ProviderID string
	AccountID  string
	Access     qt.Null[string]
	Refresh    qt.Null[string]
}

func (a *Auth) dbTokenSecretsPage(ctx context.Context, after AccountID, limit int) ([]tokenSecretRow, error) {
	acc := db.AuthAccounts
	byID := q.KeyAsc(acc.ID)
	var afterPred q.Pred
	if !after.IsZero() {
		afterPred = q.After(byID.After(after))
	}
	return queryAll[tokenSecretRow](ctx, a.db, a.dialect,
		q.Select(acc.ID, acc.ProviderID, acc.AccountID, acc.AccessTokenEnc, acc.RefreshTokenEnc).
			From(acc).
			Where(
				afterPred,
				q.Or(acc.AccessTokenEnc.IsNotNull(), acc.RefreshTokenEnc.IsNotNull()),
			).
			OrderBy(q.KeyOrder(byID)...).
			Limit(int64(limit)))
}

func (a *Auth) dbReplaceTokenSecrets(ctx context.Context, r tokenSecretRow, newAccess, newRefresh *string) (bool, error) {
	acc := db.AuthAccounts
	var accessMatch, refreshMatch q.Pred
	if r.Access.IsNull() {
		accessMatch = acc.AccessTokenEnc.IsNull()
	} else {
		accessMatch = acc.AccessTokenEnc.Eq(r.Access)
	}
	if r.Refresh.IsNull() {
		refreshMatch = acc.RefreshTokenEnc.IsNull()
	} else {
		refreshMatch = acc.RefreshTokenEnc.Eq(r.Refresh)
	}
	tag, err := a.exec(ctx,
		q.Update(acc).
			Set(
				acc.AccessTokenEnc.To(qt.FromPtr(newAccess)),
				acc.RefreshTokenEnc.To(qt.FromPtr(newRefresh)),
			).
			Where(acc.ID.Eq(r.ID), accessMatch, refreshMatch))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
