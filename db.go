package authgo

import (
	"context"
	_ "embed"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

type scanner interface {
	Scan(dest ...any) error
}
