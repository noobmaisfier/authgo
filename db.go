package authgo

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/noobmaisfier/authgo/db"
	"github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pgxexec"
	"github.com/noobmaisfier/qlx/qt"
)

// Types d'identifiants opaques (bigint en base, chaîne base58 de 11 caractères en JSON/URLs).
// Voir qlx.yaml (ids: string) et Config.IDKey.
type (
	UserID    = db.AuthUserID
	SessionID = db.AuthSessionID
	AccountID = db.AuthAccountID
	PasskeyID = db.AuthPasskeyID
)

// DB est le sous-ensemble de pgx utilisé par authgo.
// *pgxpool.Pool, *pgx.Conn et pgx.Tx l'implémentent.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SchemaSQL est le schéma des tables auth_* (idempotent).
// Tu peux le copier dans tes propres migrations au lieu d'appeler Migrate.
//
//go:embed migrations/001_auth.sql
var SchemaSQL string

// OAuthSchemaSQL est le schéma des états OAuth (idempotent, à appliquer après SchemaSQL).
//
//go:embed migrations/002_oauth.sql
var OAuthSchemaSQL string

// TwoFactorSchemaSQL : colonnes et table de la 2FA (idempotent, après OAuthSchemaSQL).
//
//go:embed migrations/003_two_factor.sql
var TwoFactorSchemaSQL string

// PasskeySchemaSQL : passkeys et défis WebAuthn (idempotent, après TwoFactorSchemaSQL).
//
//go:embed migrations/004_passkeys.sql
var PasskeySchemaSQL string

// OAuthExtrasSchemaSQL : tokens des fournisseurs et données de jetons (idempotent, après PasskeySchemaSQL).
//
//go:embed migrations/005_oauth_extras.sql
var OAuthExtrasSchemaSQL string

// PhoneSchemaSQL : numéros vérifiés, journal des SMS et verrou de rafraîchissement (idempotent, en dernier).
//
//go:embed migrations/006_phone_and_leases.sql
var PhoneSchemaSQL string

// AccountSchemaSQL : email optionnel, codes téléphone, liens magiques (idempotent, en dernier).
//
//go:embed migrations/007_account_lifecycle.sql
var AccountSchemaSQL string

// Migrate applique les schémas dans l'ordre (idempotent).
func Migrate(ctx context.Context, db DB) error {
	for _, sql := range []string{SchemaSQL, OAuthSchemaSQL, TwoFactorSchemaSQL, PasskeySchemaSQL, OAuthExtrasSchemaSQL, PhoneSchemaSQL, AccountSchemaSQL} {
		if _, err := db.Exec(ctx, sql); err != nil {
			return err
		}
	}
	return nil
}

func (a *Auth) exec(ctx context.Context, st qlx.Statement, binds ...qlx.Binding) (pgconn.CommandTag, error) {
	return execStmt(ctx, a.db, a.dialect, st, binds...)
}

func (a *Auth) execAffected(ctx context.Context, st qlx.Statement, binds ...qlx.Binding) (int64, error) {
	return execAffectedStmt(ctx, a.db, a.dialect, st, binds...)
}

func (a *Auth) exists(ctx context.Context, from qlx.FromItem, where ...qlx.Pred) (bool, error) {
	return pgxexec.Exists(ctx, a.db, a.dialect, from, where...)
}

func execStmt(ctx context.Context, q pgxexec.Querier, d qlx.Dialect, st qlx.Statement, binds ...qlx.Binding) (pgconn.CommandTag, error) {
	rendered, err := qlx.Render(d, st)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return pgxexec.Exec(ctx, q, rendered, binds...)
}

func execAffectedStmt(ctx context.Context, q pgxexec.Querier, d qlx.Dialect, st qlx.Statement, binds ...qlx.Binding) (int64, error) {
	rendered, err := qlx.Render(d, st)
	if err != nil {
		return 0, err
	}
	return pgxexec.ExecAffected(ctx, q, rendered, binds...)
}

func queryOne[R any](ctx context.Context, q pgxexec.Querier, d qlx.Dialect, st qlx.Statement, binds ...qlx.Binding) (R, error) {
	var zero R
	rendered, err := qlx.Render(d, st)
	if err != nil {
		return zero, err
	}
	return pgxexec.One[R](ctx, q, rendered, binds...)
}

func queryMaybe[R any](ctx context.Context, q pgxexec.Querier, d qlx.Dialect, st qlx.Statement, binds ...qlx.Binding) (qt.Opt[R], error) {
	rendered, err := qlx.Render(d, st)
	if err != nil {
		return qt.Unset[R](), err
	}
	return pgxexec.Maybe[R](ctx, q, rendered, binds...)
}

func queryAll[R any](ctx context.Context, q pgxexec.Querier, d qlx.Dialect, st qlx.Statement, binds ...qlx.Binding) ([]R, error) {
	rendered, err := qlx.Render(d, st)
	if err != nil {
		return nil, err
	}
	return pgxexec.All[R](ctx, q, rendered, binds...)
}

func (a *Auth) inTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if starter, ok := a.db.(pgxexec.TxStarter); ok {
		return pgxexec.InTx(ctx, starter, pgx.TxOptions{}, pgxexec.Retry{}, fn)
	}
	if tx, ok := a.db.(pgx.Tx); ok {
		return fn(ctx, tx)
	}
	return ErrInternal
}
