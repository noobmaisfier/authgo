package authgo

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/pgxexec"
	"github.com/noobmaisfier/qlx/qt"
)

var (
	pOAuthProviderID = q.NewParam[string]()

	qAccountTokens = func() pgxexec.Static2[storedTokensRow, UserID, string] {
		acc := db.AuthAccounts
		return pgxexec.NewStatic2[storedTokensRow](
			q.Dialect{Version: q.PG18},
			q.Tagged("account_tokens",
				q.Select(acc.AccountID, acc.AccessTokenEnc, acc.RefreshTokenEnc, acc.AccessTokenExpiresAt, acc.Scope).
					From(acc).
					Where(acc.UserID.EqX(pUserID), acc.ProviderID.EqX(pOAuthProviderID)).
					OrderBy(acc.UpdatedAt.Desc()).
					Limit(1)),
			pUserID, pOAuthProviderID,
		)
	}()
)

//qlx:row
type oauthStateRow struct {
	Provider           string
	CodeVerifier       string
	CallbackURL        qt.Null[string]
	ErrorCallbackURL   qt.Null[string]
	NewUserCallbackURL qt.Null[string]
	LinkUserID         qt.Null[UserID]
}

//qlx:row
type accountRow struct {
	ID         AccountID
	ProviderID string
	CreatedAt  time.Time
}

//qlx:row
type storedTokensRow struct {
	AccountID  string
	AccessEnc  qt.Null[string]
	RefreshEnc qt.Null[string]
	ExpiresAt  qt.Null[time.Time]
	Scope      qt.Null[string]
}

//qlx:row
type accountTokensByIDRow struct {
	ProviderID string
	AccountID  string
	AccessEnc  qt.Null[string]
	RefreshEnc qt.Null[string]
	ExpiresAt  qt.Null[time.Time]
	Scope      qt.Null[string]
}

func (a *Auth) dbInsertOAuthState(ctx context.Context, stateHash string, st oauthState, expiresAt time.Time) error {
	os := db.AuthOauthStates
	_, err := a.exec(ctx,
		q.InsertInto(os).Row(
			os.StateHash.To(stateHash),
			os.Provider.To(st.Provider),
			os.CodeVerifier.To(st.CodeVerifier),
			os.CallbackURL.To(qt.FromPtr(strPtr(st.CallbackURL))),
			os.ErrorCallbackURL.To(qt.FromPtr(strPtr(st.ErrorCallbackURL))),
			os.NewUserCallbackURL.To(qt.FromPtr(strPtr(st.NewUserCallbackURL))),
			os.LinkUserID.To(st.LinkUserID),
			os.ExpiresAt.To(expiresAt),
		))
	return err
}

// dbConsumeOAuthState : usage unique. pgx.ErrNoRows si inconnu ou expiré.
func (a *Auth) dbConsumeOAuthState(ctx context.Context, stateHash string) (oauthState, error) {
	os := db.AuthOauthStates
	row, err := queryOne[oauthStateRow](ctx, a.db, a.dialect,
		q.DeleteFrom(os).
			Where(os.StateHash.Eq(stateHash), os.ExpiresAt.GtX(pg.Now())).
			Returning(os.Provider, os.CodeVerifier, os.CallbackURL, os.ErrorCallbackURL, os.NewUserCallbackURL, os.LinkUserID))
	if err != nil {
		return oauthState{}, err
	}
	return oauthState{
		Provider:           row.Provider,
		CodeVerifier:       row.CodeVerifier,
		CallbackURL:        row.CallbackURL.V,
		ErrorCallbackURL:   row.ErrorCallbackURL.V,
		NewUserCallbackURL: row.NewUserCallbackURL.V,
		LinkUserID:         row.LinkUserID,
	}, nil
}

// dbAccountUser : pgx.ErrNoRows si ce compte fournisseur n'est lié à personne.
func (a *Auth) dbAccountUser(ctx context.Context, providerID, accountID string) (UserID, error) {
	acc := db.AuthAccounts
	return queryOne[UserID](ctx, a.db, a.dialect,
		q.Select(acc.UserID).From(acc).Where(acc.ProviderID.Eq(providerID), acc.AccountID.Eq(accountID)))
}

func (a *Auth) dbInsertAccount(ctx context.Context, userID UserID, providerID, accountID string) error {
	acc := db.AuthAccounts
	_, err := a.exec(ctx,
		q.InsertInto(acc).
			Row(
				acc.UserID.To(userID),
				acc.ProviderID.To(providerID),
				acc.AccountID.To(accountID),
			).
			OnConflict(acc.ProviderID, acc.AccountID).
			DoNothing())
	return err
}

// Création atomique de l'utilisateur et de son compte fournisseur.
func (a *Auth) dbInsertOAuthUser(ctx context.Context, name, email string, emailVerified bool, image *string,
	providerID, providerAccountID string) (User, error) {
	u := db.AuthUsers
	acc := db.AuthAccounts
	var out User
	err := a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		row, err := queryOne[userRow](ctx, tx, a.dialect,
			q.InsertInto(u).
				Row(
					u.Name.To(name),
					u.Email.To(qt.Some(email)),
					u.EmailVerified.To(emailVerified),
					u.Image.To(qt.FromPtr(image)),
				).
				Returning(userReturningCols(u)...))
		if err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.InsertInto(acc).
				Row(
					acc.UserID.To(row.ID),
					acc.ProviderID.To(providerID),
					acc.AccountID.To(providerAccountID),
				)); err != nil {
			return err
		}
		out = row.toUser()
		return nil
	})
	return out, err
}

// dbNeutralizeUnverified : supprime mot de passe, sessions et tokens d'un compte non vérifié avant liaison OAuth.
func (a *Auth) dbNeutralizeUnverified(ctx context.Context, userID UserID) error {
	u := db.AuthUsers
	acc := db.AuthAccounts
	s := db.AuthSessions
	v := db.AuthVerifications
	return a.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := execStmt(ctx, tx, a.dialect,
			q.Update(u).
				Set(u.EmailVerified.To(true), u.UpdatedAt.ToX(pg.Now())).
				Where(u.ID.Eq(userID), u.EmailVerified.IsFalse()))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(acc).Where(acc.ProviderID.Eq("credential"), acc.UserID.Eq(userID))); err != nil {
			return err
		}
		if _, err := execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(s).Where(s.UserID.Eq(userID))); err != nil {
			return err
		}
		_, err = execStmt(ctx, tx, a.dialect,
			q.DeleteFrom(v).Where(v.UserID.Eq(userID)))
		return err
	})
}

func (a *Auth) dbListAccounts(ctx context.Context, userID UserID) ([]Account, error) {
	acc := db.AuthAccounts
	rows, err := queryAll[accountRow](ctx, a.db, a.dialect,
		q.Select(acc.ID, acc.ProviderID, acc.CreatedAt).
			From(acc).
			Where(acc.UserID.Eq(userID)).
			OrderBy(acc.CreatedAt.Asc()))
	if err != nil {
		return nil, err
	}
	out := make([]Account, len(rows))
	for i, r := range rows {
		out[i] = Account{ID: r.ID, ProviderID: r.ProviderID, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

// dbDeleteAccount refuse de supprimer la dernière méthode de connexion utilisable.
func (a *Auth) dbDeleteAccount(ctx context.Context, id AccountID, userID UserID, phoneLogin, magicLink bool) (int64, error) {
	acc := db.AuthAccounts.As("a")
	o := db.AuthAccounts.As("o")
	pk := db.AuthPasskeys.As("pk")
	u := db.AuthUsers.As("u")
	tag, err := a.exec(ctx,
		q.DeleteFrom(acc).
			Where(
				acc.ID.Eq(id),
				acc.UserID.Eq(userID),
				q.Or(
					q.Exists(q.Select(q.Val(1)).From(o).Where(
						o.UserID.Eq(userID),
						o.ID.Ne(id),
						q.Or(o.ProviderID.Ne("credential"), o.PasswordHash.IsNotNull()),
					)),
					q.Exists(q.Select(q.Val(1)).From(pk).Where(pk.UserID.Eq(userID))),
					q.If(phoneLogin, q.Exists(q.Select(q.Val(1)).From(u).Where(u.ID.Eq(userID), u.PhoneNumber.IsNotNull()))),
					q.If(magicLink, q.Exists(q.Select(q.Val(1)).From(u).Where(u.ID.Eq(userID), u.Email.IsNotNull()))),
				),
			))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// dbStoreAccountTokens : le refresh token existant est conservé quand le fournisseur n'en renvoie pas de nouveau.
func (a *Auth) dbStoreAccountTokens(ctx context.Context, providerID, accountID, accessEnc string, refreshEnc *string, expiresAt *time.Time, scope string) error {
	acc := db.AuthAccounts
	var refreshOpt qt.Opt[qt.Null[string]]
	if refreshEnc != nil && *refreshEnc != "" {
		refreshOpt = qt.Of(qt.Some(*refreshEnc))
	}
	_, err := a.exec(ctx,
		q.Update(acc).
			Set(
				acc.AccessTokenEnc.To(qt.Some(accessEnc)),
				acc.RefreshTokenEnc.ToIf(refreshOpt),
				acc.AccessTokenExpiresAt.To(qt.FromPtr(expiresAt)),
				acc.Scope.To(qt.FromPtr(strPtr(scope))),
				acc.RefreshLockUntil.ToNull(),
				acc.UpdatedAt.ToX(pg.Now()),
			).
			Where(acc.ProviderID.Eq(providerID), acc.AccountID.Eq(accountID)))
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
func (a *Auth) dbAccountTokens(ctx context.Context, userID UserID, providerID string) (storedTokens, error) {
	row, err := qAccountTokens.One(ctx, a.db, userID, providerID)
	if err != nil {
		return storedTokens{}, err
	}
	return storedTokens{
		AccountID:  row.AccountID,
		AccessEnc:  row.AccessEnc.Ptr(),
		RefreshEnc: row.RefreshEnc.Ptr(),
		ExpiresAt:  row.ExpiresAt.Ptr(),
		Scope:      row.Scope.V,
	}, nil
}

// dbInsertTicket : billet à usage unique portant des données (fin d'une connexion form_post).
func (a *Auth) dbInsertTicket(ctx context.Context, userID UserID, tokenHash, data string, expiresAt time.Time) error {
	v := db.AuthVerifications
	_, err := a.exec(ctx,
		q.InsertInto(v).Row(
			v.UserID.To(userID),
			v.Kind.To(kindOAuthTicket),
			v.TokenHash.To(tokenHash),
			v.Data.To(qt.Some(data)),
			v.ExpiresAt.To(expiresAt),
		))
	return err
}

// dbConsumeTicket : pgx.ErrNoRows si le billet est inconnu, expiré ou déjà utilisé.
func (a *Auth) dbConsumeTicket(ctx context.Context, tokenHash string) (userID UserID, data string, err error) {
	v := db.AuthVerifications
	row, err := queryOne[verificationDataRow](ctx, a.db, a.dialect,
		q.DeleteFrom(v).
			Where(v.TokenHash.Eq(tokenHash), v.Kind.Eq(kindOAuthTicket), v.ExpiresAt.GtX(pg.Now())).
			Returning(v.UserID, v.Data))
	if err != nil {
		return UserID{}, "", err
	}
	return row.UserID, row.Data.V, nil
}

// dbAccountTokensByID : tokens d'un compte précis (avant sa suppression). pgx.ErrNoRows si introuvable.
func (a *Auth) dbAccountTokensByID(ctx context.Context, id AccountID, userID UserID) (providerID string, t storedTokens, err error) {
	acc := db.AuthAccounts
	row, err := queryOne[accountTokensByIDRow](ctx, a.db, a.dialect,
		q.Select(acc.ProviderID, acc.AccountID, acc.AccessTokenEnc, acc.RefreshTokenEnc, acc.AccessTokenExpiresAt, acc.Scope).
			From(acc).
			Where(acc.ID.Eq(id), acc.UserID.Eq(userID)))
	if err != nil {
		return "", storedTokens{}, err
	}
	return row.ProviderID, storedTokens{
		AccountID:  row.AccountID,
		AccessEnc:  row.AccessEnc.Ptr(),
		RefreshEnc: row.RefreshEnc.Ptr(),
		ExpiresAt:  row.ExpiresAt.Ptr(),
		Scope:      row.Scope.V,
	}, nil
}

func (a *Auth) dbClearAccountTokens(ctx context.Context, providerID, accountID string) error {
	acc := db.AuthAccounts
	_, err := a.exec(ctx,
		q.Update(acc).
			Set(
				acc.AccessTokenEnc.ToNull(),
				acc.RefreshTokenEnc.ToNull(),
				acc.AccessTokenExpiresAt.ToNull(),
				acc.Scope.ToNull(),
				acc.UpdatedAt.ToX(pg.Now()),
			).
			Where(acc.ProviderID.Eq(providerID), acc.AccountID.Eq(accountID)))
	return err
}

// dbAcquireRefreshLease prend, atomiquement, le droit exclusif de rafraîchir les tokens de ce compte pendant `lease`.
func (a *Auth) dbAcquireRefreshLease(ctx context.Context, providerID, accountID string, lease time.Duration) (bool, error) {
	acc := db.AuthAccounts
	until := time.Now().Add(lease)
	tag, err := a.exec(ctx,
		q.Update(acc).
			Set(acc.RefreshLockUntil.To(qt.Some(until))).
			Where(
				acc.ProviderID.Eq(providerID),
				acc.AccountID.Eq(accountID),
				q.Or(acc.RefreshLockUntil.IsNull(), acc.RefreshLockUntil.LtX(q.Nullable(pg.Now()))),
			))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *Auth) dbReleaseRefreshLease(ctx context.Context, providerID, accountID string) error {
	acc := db.AuthAccounts
	_, err := a.exec(ctx,
		q.Update(acc).
			Set(acc.RefreshLockUntil.ToNull()).
			Where(acc.ProviderID.Eq(providerID), acc.AccountID.Eq(accountID)))
	return err
}
