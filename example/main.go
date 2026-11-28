package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/noobmaisfier/authgo"
)

func main() {
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	if err := authgo.Migrate(ctx, pool); err != nil {
		log.Fatal(err)
	}

	// Fournisseurs OAuth activés si les variables d'environnement sont définies.
	// URL de callback à déclarer chez eux : http://localhost:8080/api/auth/oauth/callback/{google|github}
	var providers []authgo.OAuthProvider
	if id := os.Getenv("GOOGLE_CLIENT_ID"); id != "" {
		// WithAudiences : client IDs iOS/Android de Google pour la connexion native (ID token).
		providers = append(providers, authgo.Google(id, os.Getenv("GOOGLE_CLIENT_SECRET")).
			WithAudiences(os.Getenv("GOOGLE_IOS_CLIENT_ID"), os.Getenv("GOOGLE_ANDROID_CLIENT_ID")))
	}
	if key := os.Getenv("APPLE_PRIVATE_KEY_P8"); key != "" {
		// Apple web + natif : Services ID, Team ID, Key ID, contenu du .p8 (+ bundle ID iOS en audience)
		providers = append(providers, authgo.AppleWeb(os.Getenv("APPLE_SERVICES_ID"), os.Getenv("APPLE_TEAM_ID"), os.Getenv("APPLE_KEY_ID"), key).
			WithAudiences(os.Getenv("APPLE_BUNDLE_ID")))
	} else if bundle := os.Getenv("APPLE_BUNDLE_ID"); bundle != "" {
		providers = append(providers, authgo.Apple(bundle)) // connexion native uniquement
	}
	if id := os.Getenv("GITHUB_CLIENT_ID"); id != "" {
		providers = append(providers, authgo.GitHub(id, os.Getenv("GITHUB_CLIENT_SECRET")))
	}

	// 2FA : clé AES de 32 octets en base64 (générer avec `openssl rand -base64 32`).
	var twoFactor authgo.TwoFactorConfig
	if k := os.Getenv("AUTH_2FA_KEY"); k != "" {
		key, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			log.Fatal("AUTH_2FA_KEY invalide : ", err)
		}
		twoFactor = authgo.TwoFactorConfig{Enabled: true, Issuer: "MonSaaS", EncryptionKey: key}
	}

	var tokenKey []byte
	if k := os.Getenv("AUTH_OAUTH_TOKEN_KEY"); k != "" {
		var kerr error
		if tokenKey, kerr = base64.StdEncoding.DecodeString(k); kerr != nil {
			log.Fatal("AUTH_OAUTH_TOKEN_KEY invalide : ", kerr)
		}
	}

	auth, err := authgo.New(authgo.Config{
		DB:             pool,
		BaseURL:        "http://localhost:8080",
		TrustedOrigins: []string{"http://localhost:5173"}, // ton front (Vite, Next...)
		EmailAndPassword: authgo.EmailAndPasswordConfig{
			SendResetPassword: func(ctx context.Context, m authgo.EmailPayload) error {
				log.Printf("[email] reset pour %s : %s", m.User.Email, m.URL) // remplace par Resend/SES/SMTP
				return nil
			},
		},
		// StoreTokens : appeler les APIs du fournisseur avec auth.OAuthAccessToken (clé AES de 32 octets).
		OAuth: authgo.OAuthConfig{Providers: providers, StoreTokens: len(tokenKey) == 32, TokenEncryptionKey: tokenKey},
		// Passkeys : RPID = hôte de la première origine de confiance (ici localhost).
		Passkey:   authgo.PasskeyConfig{Enabled: os.Getenv("AUTH_PASSKEYS") == "1", RPName: "MonSaaS"},
		TwoFactor: twoFactor,
		// SMS (vérification de numéro + 2FA) : branche ton opérateur dans Send.
		SMS: authgo.SMSConfig{Send: func(ctx context.Context, m authgo.SMSMessage) error {
			log.Printf("[sms] à %s (%s) : code %s", m.Phone, m.Purpose, m.Code) // remplace par Twilio, Vonage...
			return nil
		}},
		Hooks: authgo.Hooks{
			// Exemple : refuser un domaine. Toute autre erreur => USER_CREATION_REJECTED.
			BeforeUserCreate: func(ctx context.Context, d authgo.UserDraft) error {
				if strings.HasSuffix(d.Email, "@spam.example") {
					return authgo.NewError(403, "DOMAIN_NOT_ALLOWED", "Ce domaine n'est pas autorisé")
				}
				return nil
			},
			OnUserCreated: func(ctx context.Context, u authgo.User) error {
				log.Printf("nouvel utilisateur %s", u.Email) // ex. créer son workspace / boutique
				return nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	auth.StartCleanup(ctx, time.Hour)

	mux := http.NewServeMux()
	auth.Mount(mux) // /api/auth/*

	mux.Handle("GET /api/me", auth.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sd := authgo.FromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sd.User)
	})))

	log.Println("écoute sur :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
