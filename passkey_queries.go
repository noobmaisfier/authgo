package authgo

import (
	"context"
	"encoding/json"
	"time"

	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
	"github.com/noobmaisfier/qlx/qt"
)

//qlx:row
type passkeyScanRow struct {
	ID         PasskeyID
	Name       string
	Credential qt.JSONB[json.RawMessage]
	CreatedAt  time.Time
	LastUsedAt qt.Null[time.Time]
}

type passkeyRow struct {
	ID         PasskeyID
	Name       string
	Credential []byte
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

//qlx:row
type waChallengeRow struct {
	Session qt.JSONB[json.RawMessage]
	UserID  qt.Null[UserID]
	Name    qt.Null[string]
}

func (a *Auth) dbInsertWAChallenge(ctx context.Context, idHash, kind string, userID qt.Null[UserID], name string, session []byte, expiresAt time.Time) error {
	wc := db.AuthWebauthnChallenges
	_, err := a.exec(ctx,
		q.InsertInto(wc).Row(
			wc.IDHash.To(idHash),
			wc.Kind.To(kind),
			wc.UserID.To(userID),
			wc.Session.To(qt.Raw(session)),
			wc.Name.To(qt.FromPtr(strPtr(name))),
			wc.ExpiresAt.To(expiresAt),
		))
	return err
}

// dbConsumeWAChallenge : usage unique. pgx.ErrNoRows si inconnu, expiré ou d'un autre type.
func (a *Auth) dbConsumeWAChallenge(ctx context.Context, idHash, kind string) (session []byte, userID qt.Null[UserID], name string, err error) {
	wc := db.AuthWebauthnChallenges
	row, err := queryOne[waChallengeRow](ctx, a.db, a.dialect,
		q.DeleteFrom(wc).
			Where(wc.IDHash.Eq(idHash), wc.Kind.Eq(kind), wc.ExpiresAt.GtX(pg.Now())).
			Returning(wc.Session, wc.UserID, wc.Name))
	if err != nil {
		return nil, qt.None[UserID](), "", err
	}
	return row.Session.V, row.UserID, row.Name.V, nil
}

func (a *Auth) dbPasskeysByUser(ctx context.Context, userID UserID) ([]passkeyRow, error) {
	pk := db.AuthPasskeys
	rows, err := queryAll[passkeyScanRow](ctx, a.db, a.dialect,
		q.Select(pk.ID, pk.Name, pk.Credential, pk.CreatedAt, pk.LastUsedAt).
			From(pk).
			Where(pk.UserID.Eq(userID)).
			OrderBy(pk.CreatedAt.Asc()))
	if err != nil {
		return nil, err
	}
	out := make([]passkeyRow, len(rows))
	for i, r := range rows {
		out[i] = passkeyRow{
			ID:         r.ID,
			Name:       r.Name,
			Credential: r.Credential.V,
			CreatedAt:  r.CreatedAt,
			LastUsedAt: r.LastUsedAt.Ptr(),
		}
	}
	return out, nil
}

// dbPasskeyOwner : pgx.ErrNoRows si l'identifiant de credential est inconnu.
func (a *Auth) dbPasskeyOwner(ctx context.Context, credentialID []byte) (UserID, error) {
	pk := db.AuthPasskeys
	return queryOne[UserID](ctx, a.db, a.dialect,
		q.Select(pk.UserID).From(pk).Where(pk.CredentialID.Eq(credentialID)))
}

func (a *Auth) dbInsertPasskey(ctx context.Context, userID UserID, name string, credentialID, credential []byte) (PasskeyID, error) {
	pk := db.AuthPasskeys
	return queryOne[PasskeyID](ctx, a.db, a.dialect,
		q.InsertInto(pk).
			Row(
				pk.UserID.To(userID),
				pk.Name.To(name),
				pk.CredentialID.To(credentialID),
				pk.Credential.To(qt.Raw(credential)),
			).
			Returning(pk.ID))
}

// dbTouchPasskey enregistre le compteur et les drapeaux mis à jour après une connexion.
func (a *Auth) dbTouchPasskey(ctx context.Context, credentialID, credential []byte) error {
	pk := db.AuthPasskeys
	_, err := a.exec(ctx,
		q.Update(pk).
			Set(pk.Credential.To(qt.Raw(credential)), pk.LastUsedAt.ToX(q.Nullable(pg.Now()))).
			Where(pk.CredentialID.Eq(credentialID)))
	return err
}

func (a *Auth) dbRenamePasskey(ctx context.Context, id PasskeyID, userID UserID, name string) (int64, error) {
	pk := db.AuthPasskeys
	tag, err := a.exec(ctx,
		q.Update(pk).
			Set(pk.Name.To(name)).
			Where(pk.ID.Eq(id), pk.UserID.Eq(userID)))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// dbDeletePasskey refuse de supprimer la dernière méthode de connexion utilisable.
func (a *Auth) dbDeletePasskey(ctx context.Context, id PasskeyID, userID UserID, phoneLogin, magicLink bool) (int64, error) {
	p := db.AuthPasskeys.As("p")
	o := db.AuthPasskeys.As("o")
	acc := db.AuthAccounts.As("a")
	u := db.AuthUsers.As("u")
	tag, err := a.exec(ctx,
		q.DeleteFrom(p).
			Where(
				p.ID.Eq(id),
				p.UserID.Eq(userID),
				q.Or(
					q.Exists(q.Select(q.Val(1)).From(o).Where(o.UserID.Eq(userID), o.ID.Ne(id))),
					q.Exists(q.Select(q.Val(1)).From(acc).Where(
						acc.UserID.Eq(userID),
						q.Or(acc.ProviderID.Ne("credential"), acc.PasswordHash.IsNotNull()),
					)),
					q.If(phoneLogin, q.Exists(q.Select(q.Val(1)).From(u).Where(u.ID.Eq(userID), u.PhoneNumber.IsNotNull()))),
					q.If(magicLink, q.Exists(q.Select(q.Val(1)).From(u).Where(u.ID.Eq(userID), u.Email.IsNotNull()))),
				),
			))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
