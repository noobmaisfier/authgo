package authgo

import (
	"context"
	"time"
)

func (a *Auth) dbInsertOAuthState(ctx context.Context, stateHash string, st oauthState, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_oauth_states
			(state_hash, provider, code_verifier, callback_url, error_callback_url, new_user_callback_url, link_user_id, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		stateHash, st.Provider, st.CodeVerifier,
		strPtr(st.CallbackURL), strPtr(st.ErrorCallbackURL), strPtr(st.NewUserCallbackURL), strPtr(st.LinkUserID),
		expiresAt)
	return err
}

// dbConsumeOAuthState : usage unique. pgx.ErrNoRows si inconnu ou expiré.
func (a *Auth) dbConsumeOAuthState(ctx context.Context, stateHash string) (oauthState, error) {
	var st oauthState
	var cb, ecb, ncb, link *string
	err := a.db.QueryRow(ctx, `
		DELETE FROM auth_oauth_states
		WHERE state_hash = $1 AND expires_at > now()
		RETURNING provider, code_verifier, callback_url, error_callback_url, new_user_callback_url, link_user_id`,
		stateHash).Scan(&st.Provider, &st.CodeVerifier, &cb, &ecb, &ncb, &link)
	st.CallbackURL, st.ErrorCallbackURL, st.NewUserCallbackURL, st.LinkUserID = deref(cb), deref(ecb), deref(ncb), deref(link)
	return st, err
}

// dbAccountUser : pgx.ErrNoRows si ce compte fournisseur n'est lié à personne.
func (a *Auth) dbAccountUser(ctx context.Context, providerID, accountID string) (string, error) {
	var userID string
	err := a.db.QueryRow(ctx, `SELECT user_id FROM auth_accounts WHERE provider_id = $1 AND account_id = $2`,
		providerID, accountID).Scan(&userID)
	return userID, err
}

func (a *Auth) dbInsertAccount(ctx context.Context, id, userID, providerID, accountID string) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_accounts (id, user_id, provider_id, account_id)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (provider_id, account_id) DO NOTHING`, id, userID, providerID, accountID)
	return err
}

// Création atomique de l'utilisateur et de son compte fournisseur.
func (a *Auth) dbInsertOAuthUser(ctx context.Context, userID, name, email string, emailVerified bool, image *string,
	accountID, providerID, providerAccountID string) (User, error) {
	return scanUser(a.db.QueryRow(ctx, `
		WITH u AS (
			INSERT INTO auth_users (id, name, email, email_verified, image) VALUES ($1, $2, $3, $4, $5)
			RETURNING `+userCols+`
		), a AS (
			INSERT INTO auth_accounts (id, user_id, provider_id, account_id)
			SELECT $6::text, u.id, $7::text, $8::text FROM u
		)
		SELECT `+userCols+` FROM u`,
		userID, name, email, emailVerified, image, accountID, providerID, providerAccountID))
}

// dbNeutralizeUnverified : un compte dont l'email n'a jamais été vérifié a pu être créé par
// quelqu'un d'autre (squat de l'email). Quand le vrai propriétaire prouve son email via un
// fournisseur, on supprime le mot de passe, les sessions et les tokens existants, puis on
// marque l'email comme vérifié. Une seule requête atomique.
func (a *Auth) dbNeutralizeUnverified(ctx context.Context, userID string) error {
	_, err := a.db.Exec(ctx, `
		WITH u AS (
			UPDATE auth_users SET email_verified = true, updated_at = now()
			WHERE id = $1 AND email_verified = false RETURNING id
		), c AS (
			DELETE FROM auth_accounts WHERE provider_id = 'credential' AND user_id IN (SELECT id FROM u)
		), s AS (
			DELETE FROM auth_sessions WHERE user_id IN (SELECT id FROM u)
		), v AS (
			DELETE FROM auth_verifications WHERE user_id IN (SELECT id FROM u)
		)
		SELECT 1`, userID)
	return err
}

func (a *Auth) dbListAccounts(ctx context.Context, userID string) ([]Account, error) {
	rows, err := a.db.Query(ctx, `
		SELECT id, provider_id, created_at FROM auth_accounts WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Account{}
	for rows.Next() {
		var acc Account
		if err := rows.Scan(&acc.ID, &acc.ProviderID, &acc.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, acc)
	}
	return out, rows.Err()
}

// dbDeleteAccount refuse de supprimer la dernière méthode de connexion utilisable (un autre compte exploitable, une
// passkey, ou, si la connexion par téléphone / lien magique est activée, un numéro / un email présent).
func (a *Auth) dbDeleteAccount(ctx context.Context, id, userID string, phoneLogin, magicLink bool) (int64, error) {
	tag, err := a.db.Exec(ctx, `
		DELETE FROM auth_accounts a
		WHERE a.id = $1 AND a.user_id = $2
		  AND (
			EXISTS (
				SELECT 1 FROM auth_accounts o
				WHERE o.user_id = $2 AND o.id <> $1
				  AND (o.provider_id <> 'credential' OR o.password_hash IS NOT NULL)
			)
			OR EXISTS (SELECT 1 FROM auth_passkeys WHERE user_id = $2)
			OR ($3::boolean AND EXISTS (SELECT 1 FROM auth_users WHERE id = $2 AND phone_number IS NOT NULL))
			OR ($4::boolean AND EXISTS (SELECT 1 FROM auth_users WHERE id = $2 AND email IS NOT NULL))
		  )`, id, userID, phoneLogin, magicLink)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// dbStoreAccountTokens : le refresh token existant est conservé quand le fournisseur n'en renvoie pas de nouveau.
func (a *Auth) dbStoreAccountTokens(ctx context.Context, providerID, accountID, accessEnc string, refreshEnc *string, expiresAt *time.Time, scope string) error {
	_, err := a.db.Exec(ctx, `
		UPDATE auth_accounts
		SET access_token_enc = $3,
		    refresh_token_enc = COALESCE($4::text, refresh_token_enc),
		    access_token_expires_at = $5,
		    scope = NULLIF($6, ''),
		    refresh_lock_until = NULL,
		    updated_at = now()
		WHERE provider_id = $1 AND account_id = $2`,
		providerID, accountID, accessEnc, refreshEnc, expiresAt, scope)
	return err
}

type storedTokens struct {
	AccountID  string
	AccessEnc  *string
	RefreshEnc *string
	ExpiresAt  *time.Time
	Scope      string
}

// dbAccountTokens : pgx.ErrNoRows si l'utilisateur n'a pas de compte chez ce fournisseur.
func (a *Auth) dbAccountTokens(ctx context.Context, userID, providerID string) (storedTokens, error) {
	var t storedTokens
	var scope *string
	err := a.db.QueryRow(ctx, `
		SELECT account_id, access_token_enc, refresh_token_enc, access_token_expires_at, scope
		FROM auth_accounts WHERE user_id = $1 AND provider_id = $2
		ORDER BY updated_at DESC LIMIT 1`, userID, providerID).
		Scan(&t.AccountID, &t.AccessEnc, &t.RefreshEnc, &t.ExpiresAt, &scope)
	t.Scope = deref(scope)
	return t, err
}

// dbInsertTicket : billet à usage unique portant des données (fin d'une connexion form_post).
func (a *Auth) dbInsertTicket(ctx context.Context, userID, tokenHash, data string, expiresAt time.Time) error {
	_, err := a.db.Exec(ctx, `
		INSERT INTO auth_verifications (id, user_id, kind, token_hash, data, expires_at)
		VALUES ($1, $2, 'oauth_ticket', $3, $4, $5)`, randomID(), userID, tokenHash, data, expiresAt)
	return err
}

// dbConsumeTicket : pgx.ErrNoRows si le billet est inconnu, expiré ou déjà utilisé.
func (a *Auth) dbConsumeTicket(ctx context.Context, tokenHash string) (userID, data string, err error) {
	var d *string
	err = a.db.QueryRow(ctx, `
		DELETE FROM auth_verifications
		WHERE token_hash = $1 AND kind = 'oauth_ticket' AND expires_at > now()
		RETURNING user_id, data`, tokenHash).Scan(&userID, &d)
	return userID, deref(d), err
}

// dbAccountTokensByID : tokens d'un compte précis (avant sa suppression). pgx.ErrNoRows si introuvable.
func (a *Auth) dbAccountTokensByID(ctx context.Context, id, userID string) (providerID string, t storedTokens, err error) {
	var scope *string
	err = a.db.QueryRow(ctx, `
		SELECT provider_id, account_id, access_token_enc, refresh_token_enc, access_token_expires_at, scope
		FROM auth_accounts WHERE id = $1 AND user_id = $2`, id, userID).
		Scan(&providerID, &t.AccountID, &t.AccessEnc, &t.RefreshEnc, &t.ExpiresAt, &scope)
	t.Scope = deref(scope)
	return
}

func (a *Auth) dbClearAccountTokens(ctx context.Context, providerID, accountID string) error {
	_, err := a.db.Exec(ctx, `
		UPDATE auth_accounts
		SET access_token_enc = NULL, refresh_token_enc = NULL, access_token_expires_at = NULL, scope = NULL, updated_at = now()
		WHERE provider_id = $1 AND account_id = $2`, providerID, accountID)
	return err
}

// dbAcquireRefreshLease prend, atomiquement, le droit exclusif de rafraîchir les tokens de ce compte pendant
// `lease`. Faux si une autre instance (ou goroutine) le détient encore ; un bail expiré (instance morte) se reprend.
func (a *Auth) dbAcquireRefreshLease(ctx context.Context, providerID, accountID string, lease time.Duration) (bool, error) {
	tag, err := a.db.Exec(ctx, `
		UPDATE auth_accounts SET refresh_lock_until = now() + make_interval(secs => $3::double precision)
		WHERE provider_id = $1 AND account_id = $2
		  AND (refresh_lock_until IS NULL OR refresh_lock_until < now())`,
		providerID, accountID, lease.Seconds())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbReleaseRefreshLease(ctx context.Context, providerID, accountID string) error {
	_, err := a.db.Exec(ctx, `UPDATE auth_accounts SET refresh_lock_until = NULL WHERE provider_id = $1 AND account_id = $2`, providerID, accountID)
	return err
}
