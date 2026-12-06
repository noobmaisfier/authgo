package authgo

import "context"

type secretRow struct {
	Key string // user_id (2FA) ou id du compte (tokens)
	Enc string
}

// dbTwoFactorSecretsPage : page de secrets TOTP, par ordre de user_id (pagination par curseur).
func (a *Auth) dbTwoFactorSecretsPage(ctx context.Context, after string, limit int) ([]secretRow, error) {
	rows, err := a.db.Query(ctx, `SELECT user_id, secret_enc FROM auth_two_factor WHERE user_id > $1 ORDER BY user_id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []secretRow
	for rows.Next() {
		var r secretRow
		if err := rows.Scan(&r.Key, &r.Enc); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// dbReplaceTwoFactorSecret : remplace seulement si la valeur n'a pas changé depuis la lecture (pas d'écrasement
// d'une écriture concurrente).
func (a *Auth) dbReplaceTwoFactorSecret(ctx context.Context, userID, oldEnc, newEnc string) (bool, error) {
	tag, err := a.db.Exec(ctx, `UPDATE auth_two_factor SET secret_enc = $3 WHERE user_id = $1 AND secret_enc = $2`, userID, oldEnc, newEnc)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

type tokenSecretRow struct {
	ID, ProviderID, AccountID string
	Access, Refresh           *string
}

func (a *Auth) dbTokenSecretsPage(ctx context.Context, after string, limit int) ([]tokenSecretRow, error) {
	rows, err := a.db.Query(ctx, `
		SELECT id, provider_id, account_id, access_token_enc, refresh_token_enc
		FROM auth_accounts
		WHERE id > $1 AND (access_token_enc IS NOT NULL OR refresh_token_enc IS NOT NULL)
		ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tokenSecretRow
	for rows.Next() {
		var r tokenSecretRow
		if err := rows.Scan(&r.ID, &r.ProviderID, &r.AccountID, &r.Access, &r.Refresh); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (a *Auth) dbReplaceTokenSecrets(ctx context.Context, r tokenSecretRow, newAccess, newRefresh *string) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE auth_accounts SET access_token_enc = $4::text, refresh_token_enc = $5::text
		WHERE id = $1
		  AND access_token_enc IS NOT DISTINCT FROM $2::text
		  AND refresh_token_enc IS NOT DISTINCT FROM $3::text`,
		r.ID, r.Access, r.Refresh, newAccess, newRefresh)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
