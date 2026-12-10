// Package authgo : authentification (email + mot de passe, sessions, reset, vérification
// d'email) pour backends Go en net/http, avec un client TypeScript (dossier client/).
package authgo

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/noobmaisfier/authgo/db"
	q "github.com/noobmaisfier/qlx"
	"github.com/noobmaisfier/qlx/pg"
)

type Auth struct {
	cfg        Config
	db         DB
	dialect    q.Dialect
	log        *slog.Logger
	rlStore    RateLimitStore
	trusted    map[string]struct{}
	apiURL     string // BaseURL + BasePath
	frontURL   string // origine front par défaut (redirections)
	cookieName string
	secure     bool
	dummyHash  string // pour égaliser le temps de réponse quand l'email n'existe pas
	handler    http.Handler

	oauth           map[string]OAuthProvider
	oauthCookieName string
	httpClient      *http.Client
	jwks            *jwksCache

	twoFactorKeys *keyring // nil si la 2FA est désactivée
	tokenKeys     *keyring // nil sans OAuth.StoreTokens

	twoFactorCookieName     string
	trustedDeviceCookieName string
	wa                      *webauthn.WebAuthn // nil si Passkey.Enabled est faux
}

func New(cfg Config) (*Auth, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	secure := strings.HasPrefix(cfg.BaseURL, "https://")
	name := cfg.Cookie.Name
	if secure && !strings.HasPrefix(name, "__") {
		name = "__Secure-" + name
	}

	rlStore := cfg.RateLimit.Store
	if rlStore == nil {
		rlStore = newMemRateLimitStore()
	}

	httpClient := cfg.OAuth.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	a := &Auth{
		cfg:        cfg,
		db:         cfg.DB,
		dialect:    q.Dialect{Version: q.PG18},
		log:        cfg.Logger,
		rlStore:    rlStore,
		trusted:    map[string]struct{}{},
		apiURL:     cfg.BaseURL + cfg.BasePath,
		frontURL:   originOf(cfg.BaseURL),
		cookieName: name,
		secure:     secure,

		oauth:      map[string]OAuthProvider{},
		httpClient: httpClient,
	}
	a.oauthCookieName = "auth_oauth_state"
	if secure {
		a.oauthCookieName = "__Secure-auth_oauth_state"
	}
	for _, p := range cfg.OAuth.Providers {
		a.oauth[p.ID] = p
	}
	a.jwks = newJWKSCache(a.httpClient)
	a.twoFactorCookieName = "auth_2fa"
	a.trustedDeviceCookieName = "auth_trusted_device"
	if secure {
		a.twoFactorCookieName = "__Secure-auth_2fa"
		a.trustedDeviceCookieName = "__Secure-auth_trusted_device"
	}
	a.trusted[originOf(cfg.BaseURL)] = struct{}{}
	for i, o := range cfg.TrustedOrigins {
		og := originOf(o)
		if og == "" {
			continue
		}
		a.trusted[og] = struct{}{}
		if i == 0 {
			a.frontURL = og
		}
	}

	hash, err := a.hashPassword("authgo-dummy-password")
	if err != nil {
		return nil, err
	}
	a.dummyHash = hash
	if cfg.TwoFactor.Enabled {
		if a.twoFactorKeys, err = newKeyring(cfg.TwoFactor.EncryptionKey, cfg.TwoFactor.PreviousEncryptionKeys); err != nil {
			return nil, err
		}
	}
	if cfg.OAuth.StoreTokens {
		if a.tokenKeys, err = newKeyring(cfg.OAuth.TokenEncryptionKey, cfg.OAuth.PreviousTokenEncryptionKeys); err != nil {
			return nil, err
		}
	}

	if cfg.Passkey.Enabled {
		wa, err := webauthn.New(&webauthn.Config{
			RPID:          cfg.Passkey.RPID,
			RPDisplayName: cfg.Passkey.RPName,
			RPOrigins:     cfg.Passkey.RPOrigins,
		})
		if err != nil {
			return nil, fmt.Errorf("authgo: configuration des passkeys : %w", err)
		}
		a.wa = wa
	}

	mux := http.NewServeMux()
	a.routes(mux)
	a.handler = http.StripPrefix(cfg.BasePath, a.withOrigin(mux))
	return a, nil
}

// Handler renvoie le http.Handler à monter sous BasePath (le préfixe est retiré pour toi).
func (a *Auth) Handler() http.Handler { return a.handler }

// Mount enregistre le handler sur BasePath + "/".
func (a *Auth) Mount(mux *http.ServeMux) { mux.Handle(a.cfg.BasePath+"/", a.handler) }

func (a *Auth) routes(mux *http.ServeMux) {
	// Credentials
	mux.HandleFunc("POST /sign-up/email", a.handle(a.limited(a.handleSignUp)))
	mux.HandleFunc("POST /sign-in/email", a.handle(a.limited(a.handleSignIn)))
	mux.HandleFunc("POST /change-password", a.handle(a.limited(a.handleChangePassword)))
	mux.HandleFunc("POST /request-password-reset", a.handle(a.limited(a.handleRequestPasswordReset)))
	mux.HandleFunc("POST /reset-password", a.handle(a.limited(a.handleResetPassword)))
	mux.HandleFunc("POST /send-verification-email", a.handle(a.limited(a.handleSendVerificationEmail)))
	mux.HandleFunc("GET /verify-email", a.handle(a.limited(a.handleVerifyEmail)))

	// OAuth
	mux.HandleFunc("POST /sign-in/oauth", a.handle(a.limited(a.handleOAuthSignIn)))
	mux.HandleFunc("GET /oauth/callback/{provider}", a.handle(a.limited(a.handleOAuthCallback)))
	mux.HandleFunc("POST /oauth/callback/{provider}", a.handle(a.limited(a.handleOAuthCallbackPost)))
	mux.HandleFunc("GET /oauth/callback/{provider}/complete", a.handle(a.limited(a.handleOAuthComplete)))
	mux.HandleFunc("POST /sign-in/oauth/id-token", a.handle(a.limited(a.handleOAuthIDToken)))
	mux.HandleFunc("POST /link-oauth/id-token", a.handle(a.limited(a.handleOAuthLinkIDToken)))
	mux.HandleFunc("POST /link-oauth", a.handle(a.limited(a.handleOAuthLink)))
	mux.HandleFunc("GET /list-accounts", a.handle(a.handleListAccounts))
	mux.HandleFunc("POST /unlink-account", a.handle(a.limited(a.handleUnlinkAccount)))

	// Double authentification (TOTP)
	mux.HandleFunc("POST /two-factor/enable", a.handle(a.limited(a.handleTwoFactorEnable)))
	mux.HandleFunc("POST /two-factor/confirm", a.handle(a.limited(a.handleTwoFactorConfirm)))
	mux.HandleFunc("POST /two-factor/disable", a.handle(a.limited(a.handleTwoFactorDisable)))
	mux.HandleFunc("POST /two-factor/regenerate-backup-codes", a.handle(a.limited(a.handleTwoFactorRegenerate)))
	mux.HandleFunc("POST /two-factor/send-otp", a.handle(a.limited(a.handleTwoFactorSendOTP)))
	mux.HandleFunc("POST /two-factor/verify", a.handle(a.limited(a.handleTwoFactorVerify)))

	// Passkeys (WebAuthn)
	mux.HandleFunc("POST /passkey/register/begin", a.handle(a.limited(a.handlePasskeyRegisterBegin)))
	mux.HandleFunc("POST /passkey/register/finish", a.handle(a.limited(a.handlePasskeyRegisterFinish)))
	mux.HandleFunc("POST /passkey/login/begin", a.handle(a.limited(a.handlePasskeyLoginBegin)))
	mux.HandleFunc("POST /passkey/login/finish", a.handle(a.limited(a.handlePasskeyLoginFinish)))
	mux.HandleFunc("GET /passkey/list", a.handle(a.handlePasskeyList))
	mux.HandleFunc("POST /passkey/rename", a.handle(a.limited(a.handlePasskeyRename)))
	mux.HandleFunc("POST /passkey/delete", a.handle(a.limited(a.handlePasskeyDelete)))

	// Téléphone (SMS)
	mux.HandleFunc("POST /phone/send-code", a.handle(a.limited(a.handlePhoneSendCode)))
	mux.HandleFunc("POST /phone/verify", a.handle(a.limited(a.handlePhoneVerify)))
	mux.HandleFunc("POST /phone/remove", a.handle(a.limited(a.handlePhoneRemove)))

	// Connexion sans mot de passe
	mux.HandleFunc("POST /sign-in/magic-link", a.handle(a.limited(a.handleMagicLinkSend)))
	mux.HandleFunc("POST /magic-link/verify", a.handle(a.limited(a.handleMagicLinkVerify)))
	mux.HandleFunc("POST /sign-in/phone/send-code", a.handle(a.limited(a.handlePhoneLoginSend)))
	mux.HandleFunc("POST /sign-in/phone/verify", a.handle(a.limited(a.handlePhoneLoginVerify)))

	// Cycle de vie du compte
	mux.HandleFunc("POST /change-email", a.handle(a.limited(a.handleChangeEmail)))
	mux.HandleFunc("POST /change-email/confirm", a.handle(a.limited(a.handleConfirmChangeEmail)))
	mux.HandleFunc("POST /delete-account", a.handle(a.limited(a.handleDeleteAccount)))
	mux.HandleFunc("POST /delete-account/confirm", a.handle(a.limited(a.handleConfirmDeleteAccount)))
	mux.HandleFunc("POST /export-data", a.handle(a.limited(a.handleExportData)))

	// Sessions
	mux.HandleFunc("GET /get-session", a.handle(a.handleGetSession))
	mux.HandleFunc("POST /sign-out", a.handle(a.handleSignOut))
	mux.HandleFunc("GET /list-sessions", a.handle(a.handleListSessions))
	mux.HandleFunc("POST /revoke-session", a.handle(a.handleRevokeSession))
	mux.HandleFunc("POST /revoke-other-sessions", a.handle(a.handleRevokeOtherSessions))

	// Utilisateur
	mux.HandleFunc("POST /update-user", a.handle(a.handleUpdateUser))

	mux.HandleFunc("/", a.handle(func(http.ResponseWriter, *http.Request) error { return ErrNotFound }))
}

// Cleanup supprime les sessions et tokens expirés.
func (a *Auth) Cleanup(ctx context.Context) error {
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthSessions).Where(db.AuthSessions.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthVerifications).Where(db.AuthVerifications.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthOauthStates).Where(db.AuthOauthStates.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthWebauthnChallenges).Where(db.AuthWebauthnChallenges.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthPhoneCodes).Where(db.AuthPhoneCodes.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	if _, err := a.exec(ctx, q.DeleteFrom(db.AuthMagicLinks).Where(db.AuthMagicLinks.ExpiresAt.LtX(pg.Now()))); err != nil {
		return err
	}
	_, err := a.exec(ctx, q.DeleteFrom(db.AuthSmsLog).Where(db.AuthSmsLog.CreatedAt.Lt(time.Now().Add(-48*time.Hour))))
	return err
}

// StartCleanup lance Cleanup périodiquement jusqu'à l'annulation de ctx.
func (a *Auth) StartCleanup(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := a.Cleanup(ctx); err != nil {
					a.log.Error("authgo: cleanup", "err", err)
				}
			}
		}
	}()
}

// async exécute fn en arrière-plan (envoi d'emails) : ne bloque pas la requête et
// n'introduit pas de différence de temps de réponse exploitable.
func (a *Auth) async(name string, fn func(ctx context.Context) error) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				a.log.Error("authgo: panic", "task", name, "panic", rec)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := fn(ctx); err != nil {
			a.log.Error("authgo: "+name, "err", err)
		}
	}()
}
