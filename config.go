package authgo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/noobmaisfier/qlx/qt"
)

// Config configure authgo. Seuls DB, BaseURL et IDKey (ou qt.SetIDKey) sont obligatoires.
type Config struct {
	// DB : *pgxpool.Pool, *pgx.Conn ou pgx.Tx (tout ce qui implémente DB).
	DB DB
	// IDKey : clé secrète (>= 16 octets) pour encoder les IDs opaques (qt.ID).
	// Obligatoire si qt.SetIDKey n'a pas déjà été appelé au démarrage.
	IDKey []byte
	// BaseURL : URL publique de l'API, ex. "https://api.monsaas.com".
	BaseURL string
	// BasePath : préfixe de montage. Défaut "/api/auth".
	BasePath string
	// TrustedOrigins : origines front autorisées (CORS + protection CSRF + redirections),
	// ex. "https://app.monsaas.com". L'origine de BaseURL est toujours de confiance.
	TrustedOrigins []string
	// TrustProxyHeaders : lit X-Real-IP / X-Forwarded-For (à activer derrière un reverse proxy
	// que tu contrôles, sinon l'IP est falsifiable).
	TrustProxyHeaders bool
	// TrustedProxyCount : nombre de proxies de confiance en frontal (défaut 1 si TrustProxyHeaders=true).
	// Permet de lire X-Forwarded-For depuis la droite sans se faire leurrer par un en-tête client forgé.
	TrustedProxyCount int

	Session          SessionConfig
	Cookie           CookieConfig
	EmailAndPassword EmailAndPasswordConfig
	RateLimit        RateLimitConfig
	Hooks            Hooks
	OAuth            OAuthConfig
	TwoFactor        TwoFactorConfig
	Passkey          PasskeyConfig
	SMS              SMSConfig
	Account          AccountConfig
	MagicLink        MagicLinkConfig
	PhoneLogin       PhoneLoginConfig
	Logger           *slog.Logger
}

// SMSConfig : envoi de SMS (vérification d'un numéro, code de secours 2FA). authgo ne parle à aucun opérateur :
// tu branches ton fournisseur (Twilio, Vonage, une passerelle locale...). Les numéros sont stockés seulement
// une fois vérifiés, et les envois sont plafonnés car un SMS coûte de l'argent et attire les abus.
type SMSConfig struct {
	// Send est appelé en arrière-plan. Le texte du message (et sa langue) sont à toi : authgo donne le code, le
	// numéro et le canal (SMSMessage.Channel : "sms" ou "whatsapp").
	Send func(ctx context.Context, m SMSMessage) error
	// Channels : canaux autorisés. Défaut ["sms"]. Ajoute "whatsapp" si ton fournisseur sait l'envoyer ; le client
	// choisit alors avec { channel: "whatsapp" }.
	Channels []string
	// CodeExpiresIn : validité du code de vérification d'un numéro. Défaut 10 minutes.
	CodeExpiresIn time.Duration
	// MaxPerUserPerHour : SMS par utilisateur et par heure (vérification + 2FA). Défaut 5.
	MaxPerUserPerHour int
	// MaxPerPhonePerDay : SMS par numéro et par jour, tous utilisateurs confondus. Défaut 10.
	MaxPerPhonePerDay int
}

// SMSMessage : code à envoyer par SMS ou WhatsApp.
type SMSMessage struct {
	User    User   // vide (User.ID.IsZero()) pour une connexion par téléphone d'un numéro encore inconnu
	Phone   string // E.164
	Code    string
	Purpose string // "verify_phone", "two_factor" ou "login"
	Channel string // "sms" ou "whatsapp"
	// NewUser : Purpose "login" vers un numéro sans compte (le compte sera créé à la vérification).
	NewUser   bool
	ExpiresIn time.Duration
}

// PasskeyConfig : connexion par passkey (WebAuthn : Face ID, Touch ID, Windows Hello, clé de sécurité).
// Les passkeys sont liées à un domaine : RPID ne pourra plus changer sans invalider toutes les passkeys.
type PasskeyConfig struct {
	Enabled bool
	// RPID : domaine de ton site sans schéma ni port, ex. "monsaas.com" (couvre app.monsaas.com).
	// Défaut : hôte de la première TrustedOrigins.
	RPID string
	// RPName : nom affiché par le navigateur. Défaut : RPID.
	RPName string
	// RPOrigins : origines front autorisées à faire la cérémonie. Défaut : TrustedOrigins.
	RPOrigins []string
}

// TwoFactorConfig : double authentification par application TOTP (Google Authenticator, 1Password...).
// Ne la désactive pas tant que des utilisateurs l'ont activée : leur connexion serait refusée
// (jamais contournée).
type TwoFactorConfig struct {
	Enabled bool
	// Issuer : nom affiché dans l'application d'authentification. Défaut : hôte de BaseURL.
	Issuer string
	// TrustDeviceExpiresIn : durée pendant laquelle « faire confiance à cet appareil » dispense du code
	// (twoFactor.verify({ trustDevice: true })). Défaut 30 jours.
	TrustDeviceExpiresIn time.Duration
	// DisableTrustedDevices : interdit complètement la fonction (le code est toujours demandé).
	DisableTrustedDevices bool
	// SendOTP active le code de secours par email : un utilisateur qui a perdu son application et ses
	// codes de secours reçoit un code à 6 chiffres (appelé en arrière-plan, comme les autres emails).
	// Attention : ce fallback rend la 2FA aussi fragile que la boîte mail. À toi de choisir.
	SendOTP func(ctx context.Context, m OTPMessage) error
	// OTPExpiresIn : durée de validité du code envoyé. Défaut 5 minutes.
	OTPExpiresIn time.Duration
	// PreviousEncryptionKeys : anciennes clés, encore lisibles pendant une rotation. Procédure : 1) mets la
	// nouvelle clé dans EncryptionKey et l'ancienne ici ; 2) déploie ; 3) lance auth.RotateEncryptionKeys (idempotent,
	// reprenable) ; 4) quand le rapport n'a plus de « Unreadable » ni d'ancienne clé en usage, retire l'ancienne.
	PreviousEncryptionKeys [][]byte
	// EncryptionKey : 32 octets (AES-256) qui chiffrent les secrets TOTP en base.
	// Génère-la une fois (ex. `openssl rand -base64 32`), garde-la hors de la base, ne la change pas.
	EncryptionKey []byte
}

type SessionConfig struct {
	// ExpiresIn : durée de vie d'une session. Défaut 7 jours.
	ExpiresIn time.Duration
	// UpdateAge : la session est prolongée si elle n'a pas été touchée depuis cette durée.
	// Défaut 24 h.
	UpdateAge time.Duration
}

type CookieConfig struct {
	// Name : défaut "auth_session" (préfixé par "__Secure-" en https).
	Name string
	// Domain : ex. ".monsaas.com" pour partager la session entre sous-domaines.
	Domain string
	// SameSite : défaut Lax. Mettre http.SameSiteNoneMode si le front est sur un autre
	// *site* que l'API (exige BaseURL en https).
	SameSite http.SameSite
}

type EmailAndPasswordConfig struct {
	// Disabled désactive l'inscription, la connexion et la réinitialisation par mot de passe
	// (utile pour une app uniquement OAuth / Passkeys / MagicLink / Téléphone).
	Disabled bool

	MinPasswordLength int // défaut 8
	MaxPasswordLength int // défaut 128

	// Argon2 : paramètres Argon2id (défauts OWASP : 19 MiB, t=2, p=1 ; bornés).
	Argon2 Argon2Config

	// RequireEmailVerification : refuse la connexion tant que l'email n'est pas vérifié.
	// Exige SendVerificationEmail.
	RequireEmailVerification bool
	// SendVerificationOnSignUp : envoie l'email de vérification à l'inscription
	// (implicite si RequireEmailVerification).
	SendVerificationOnSignUp bool
	// DisableAutoSignIn : pas de session automatique après l'inscription.
	DisableAutoSignIn bool

	ResetPasswordTokenExpiresIn time.Duration // défaut 1 h
	VerificationTokenExpiresIn  time.Duration // défaut 24 h

	// SendChangeEmailVerification active le changement d'email (POST /change-email) : le lien est envoyé à la
	// NOUVELLE adresse, qui n'est adoptée qu'une fois confirmée. ChangeEmailTokenExpiresIn : défaut 1 h.
	SendChangeEmailVerification func(ctx context.Context, m ChangeEmailPayload) error
	ChangeEmailTokenExpiresIn   time.Duration
	// SendEmailChangedNotice (optionnel) prévient l'ANCIENNE adresse que l'email du compte a changé : c'est ce qui
	// permet au vrai propriétaire de réagir si le changement n'est pas de lui.
	SendEmailChangedNotice func(ctx context.Context, m EmailChangedPayload) error

	// Envoi des emails : à toi de brancher Resend, SES, SMTP, etc.
	// Appelés en arrière-plan (goroutine) : ne bloquent pas la réponse HTTP.
	SendResetPassword     func(ctx context.Context, m EmailPayload) error
	SendVerificationEmail func(ctx context.Context, m EmailPayload) error
}

type Argon2Config struct {
	Memory  uint32 // KiB (défaut 19*1024 = 19 MiB, max 512*1024)
	Time    uint32 // itérations (défaut 2, max 16)
	Threads uint8  // parallélisme (défaut 1, max 16)
}

// OTPMessage : code à usage unique à envoyer par email (ou SMS, si tu as le numéro de l'utilisateur).
type OTPMessage struct {
	User      User
	Code      string
	ExpiresIn time.Duration
}

// ChangeEmailPayload : URL pointe vers ta page front (callbackURL ou {origine}/change-email) avec ?token=... ;
// cette page appelle authClient.confirmEmailChange({ token }) après un clic de l'utilisateur.
type ChangeEmailPayload struct {
	User     User
	NewEmail string
	URL      string
	Token    string
}

// EmailChangedPayload : User porte déjà le nouvel email.
type EmailChangedPayload struct {
	User     User
	OldEmail string
	NewEmail string
}

// AccountConfig : suppression de compte.
type AccountConfig struct {
	// SendDeleteConfirmation : si défini (et que le compte a un email), supprimer son compte exige de cliquer un
	// lien envoyé par email (page front -> authClient.confirmDeleteAccount({ token })). Sinon la suppression est
	// immédiate, après vérification du mot de passe (ou, sans mot de passe, d'une session récente).
	SendDeleteConfirmation func(ctx context.Context, m DeleteAccountPayload) error
	// DeleteTokenExpiresIn : validité du lien de confirmation. Défaut 1 h.
	DeleteTokenExpiresIn time.Duration
	// FreshSessionAge : sans mot de passe, la session doit avoir moins de cet âge pour supprimer le compte
	// sans email de confirmation. Défaut 10 minutes.
	FreshSessionAge time.Duration
}

type DeleteAccountPayload struct {
	User      User
	URL       string
	Token     string
	ExpiresIn time.Duration
}

// MagicLinkConfig : connexion par lien envoyé par email, sans mot de passe.
type MagicLinkConfig struct {
	// Send active la fonction. Le lien pointe vers ta page front (callbackURL ou {origine}/magic-link) avec
	// ?token=... ; cette page appelle authClient.magicLink.verify({ token }). Le passage par le front (et non un
	// GET direct vers l'API) empêche les scanners d'emails de consommer le lien avant l'utilisateur.
	Send func(ctx context.Context, m MagicLinkPayload) error
	// ExpiresIn : validité du lien. Défaut 15 minutes.
	ExpiresIn time.Duration
	// Cooldown : délai minimal entre deux envois à la même adresse. Défaut 30 s.
	Cooldown time.Duration
	// AutoSignUp : crée le compte à la vérification si l'email est inconnu (sinon, un email inconnu ne reçoit rien).
	AutoSignUp bool
}

type MagicLinkPayload struct {
	Email     string
	URL       string
	Token     string
	ExpiresIn time.Duration
	NewUser   bool // aucun compte n'existe encore pour cette adresse
}

// PhoneLoginConfig : connexion par numéro de téléphone, avec un code reçu par SMS ou WhatsApp (SMS.Send).
type PhoneLoginConfig struct {
	Enabled bool
	// AutoSignUp : crée le compte à la vérification du code si le numéro est inconnu. Le compte n'a alors pas
	// d'email (User.Email == nil) tant que l'utilisateur n'en ajoute pas (changement d'email).
	AutoSignUp bool
	// CodeExpiresIn : validité du code. Défaut 5 minutes.
	CodeExpiresIn time.Duration
	// MaxPerIPPerHour : envois par adresse IP et par heure (anti « SMS pumping » : l'envoi ne demande aucune
	// authentification). Défaut 20. Des plafonds par numéro/jour (SMS.MaxPerPhonePerDay) s'appliquent aussi.
	MaxPerIPPerHour int
}

type EmailPayload struct {
	User  User
	URL   string // lien à mettre dans l'email
	Token string
}

// RateLimitStore permet de brancher un backend partagé (ex. Redis, PostgreSQL) pour le rate limiting
// et le verrouillage par compte en multi-instances. S'il est nil, un store en mémoire borné est utilisé.
type RateLimitStore interface {
	Allow(ctx context.Context, key string, max int, window time.Duration) (allowed bool, err error)
	Blocked(ctx context.Context, key string, max int, window time.Duration) (blocked bool, err error)
	Reset(ctx context.Context, key string) error
}

type RateLimitConfig struct {
	Disabled      bool
	Window        time.Duration  // défaut 1 min (par IP + endpoint)
	Max           int            // défaut 10 requêtes / fenêtre / IP / endpoint sensible
	AccountWindow time.Duration  // défaut 15 min (fenêtre de blocage par compte après échecs)
	AccountMax    int            // défaut 10 échecs / fenêtre / compte
	Store         RateLimitStore // optionnel : backend partagé (nil = mémoire par processus)
}

type Hooks struct {
	// OnUserCreated est appelé après l'inscription. Une erreur est loggée mais
	// n'annule pas l'inscription.
	OnUserCreated func(ctx context.Context, u User) error

	// BeforeUserCreate est appelé avant toute création de compte (email, OAuth, ID token).
	// Renvoyer une erreur refuse la création : utilise authgo.NewError pour choisir le code et le
	// message vus par le client (sinon USER_CREATION_REJECTED). Ex. : liste d'invitations, domaines interdits.
	BeforeUserCreate func(ctx context.Context, d UserDraft) error

	// BeforeUserDelete est appelé avant la suppression d'un compte (par l'utilisateur ou DeleteUser) : renvoyer
	// une erreur la refuse (ex. commandes en cours, solde à régler). authgo.NewError choisit le code vu du client.
	BeforeUserDelete func(ctx context.Context, u User) error
	// OnUserDeleted est appelé après la suppression : c'est là que tu supprimes ou anonymises les données de ton
	// produit rattachées à cet utilisateur. Une erreur est loggée sans rien annuler.
	OnUserDeleted func(ctx context.Context, u User) error
	// ExportData ajoute les données de ton produit à l'export de l'utilisateur (clé "app" du JSON exporté).
	ExportData func(ctx context.Context, userID UserID) (map[string]any, error)

	// OnSessionCreated est appelé après chaque ouverture de session (toutes méthodes de connexion).
	// Une erreur est loggée mais n'annule pas la connexion.
	OnSessionCreated func(ctx context.Context, e SessionEvent) error
}

// UserDraft décrit un compte sur le point d'être créé.
type UserDraft struct {
	Email  string // vide pour un compte créé par téléphone
	Phone  string // E.164, renseigné pour un compte créé par téléphone
	Name   string
	Method string // "email", "oauth:{fournisseur}", "phone" ou "magic-link"
}

type SessionEvent struct {
	User    User
	Session Session
}

func (c *Config) applyDefaults() error {
	if c.DB == nil {
		return errors.New("authgo: Config.DB est requis")
	}
	if len(c.IDKey) > 0 {
		if err := qt.SetIDKey(c.IDKey); err != nil {
			return fmt.Errorf("authgo: Config.IDKey: %w", err)
		}
	} else if !qt.IDKeySet() {
		return errors.New("authgo: Config.IDKey (>= 16 octets) est requis (ou appelle qt.SetIDKey)")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("authgo: Config.BaseURL doit être une URL absolue (ex. https://api.monsaas.com)")
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	if c.BasePath == "" {
		c.BasePath = "/api/auth"
	}
	c.BasePath = "/" + strings.Trim(c.BasePath, "/")

	if c.Session.ExpiresIn <= 0 {
		c.Session.ExpiresIn = 7 * 24 * time.Hour
	}
	if c.Session.UpdateAge <= 0 {
		c.Session.UpdateAge = 24 * time.Hour
	}
	if c.Cookie.Name == "" {
		c.Cookie.Name = "auth_session"
	}
	if c.Cookie.SameSite == 0 {
		c.Cookie.SameSite = http.SameSiteLaxMode
	}
	ep := &c.EmailAndPassword
	if ep.MinPasswordLength <= 0 {
		ep.MinPasswordLength = 8
	}
	if ep.MaxPasswordLength <= 0 {
		ep.MaxPasswordLength = 128
	}
	if ep.Argon2.Memory == 0 {
		ep.Argon2.Memory = argonMemory
	}
	if ep.Argon2.Time == 0 {
		ep.Argon2.Time = argonTime
	}
	if ep.Argon2.Threads == 0 {
		ep.Argon2.Threads = argonThreads
	}
	if ep.Argon2.Memory > argonMaxMemory || ep.Argon2.Time > argonMaxTime || ep.Argon2.Threads > argonMaxThreads {
		return fmt.Errorf("authgo: EmailAndPassword.Argon2 hors bornes (max m=%d, t=%d, p=%d)", argonMaxMemory, argonMaxTime, argonMaxThreads)
	}
	if ep.ResetPasswordTokenExpiresIn <= 0 {
		ep.ResetPasswordTokenExpiresIn = time.Hour
	}
	if ep.VerificationTokenExpiresIn <= 0 {
		ep.VerificationTokenExpiresIn = 24 * time.Hour
	}
	if c.RateLimit.Window <= 0 {
		c.RateLimit.Window = time.Minute
	}
	if c.RateLimit.Max <= 0 {
		c.RateLimit.Max = 10
	}
	if c.RateLimit.AccountWindow <= 0 {
		c.RateLimit.AccountWindow = 15 * time.Minute
	}
	if c.RateLimit.AccountMax <= 0 {
		c.RateLimit.AccountMax = 10
	}
	if ep.ChangeEmailTokenExpiresIn <= 0 {
		ep.ChangeEmailTokenExpiresIn = time.Hour
	}
	if c.Account.DeleteTokenExpiresIn <= 0 {
		c.Account.DeleteTokenExpiresIn = time.Hour
	}
	if c.Account.FreshSessionAge <= 0 {
		c.Account.FreshSessionAge = 10 * time.Minute
	}
	if c.MagicLink.ExpiresIn <= 0 {
		c.MagicLink.ExpiresIn = 15 * time.Minute
	}
	if c.MagicLink.Cooldown <= 0 {
		c.MagicLink.Cooldown = 30 * time.Second
	}
	if c.PhoneLogin.CodeExpiresIn <= 0 {
		c.PhoneLogin.CodeExpiresIn = 5 * time.Minute
	}
	if c.PhoneLogin.MaxPerIPPerHour <= 0 {
		c.PhoneLogin.MaxPerIPPerHour = 20
	}
	if len(c.SMS.Channels) == 0 {
		c.SMS.Channels = []string{"sms"}
	}
	for _, ch := range c.SMS.Channels {
		if ch != "sms" && ch != "whatsapp" {
			return errors.New("authgo: SMS.Channels n'accepte que \"sms\" et \"whatsapp\"")
		}
	}
	if c.PhoneLogin.Enabled && c.SMS.Send == nil {
		return errors.New("authgo: PhoneLogin exige SMS.Send")
	}
	if c.SMS.CodeExpiresIn <= 0 {
		c.SMS.CodeExpiresIn = 10 * time.Minute
	}
	if c.SMS.MaxPerUserPerHour <= 0 {
		c.SMS.MaxPerUserPerHour = 5
	}
	if c.SMS.MaxPerPhonePerDay <= 0 {
		c.SMS.MaxPerPhonePerDay = 10
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}

	if c.TwoFactor.Enabled {
		if len(c.TwoFactor.EncryptionKey) != 32 {
			return errors.New("authgo: TwoFactor.EncryptionKey doit faire exactement 32 octets")
		}
		if c.TwoFactor.Issuer == "" {
			c.TwoFactor.Issuer = u.Hostname()
		}
		if c.TwoFactor.OTPExpiresIn <= 0 {
			c.TwoFactor.OTPExpiresIn = 5 * time.Minute
		}
		if c.TwoFactor.TrustDeviceExpiresIn <= 0 {
			c.TwoFactor.TrustDeviceExpiresIn = 30 * 24 * time.Hour
		}
	}

	if c.Passkey.Enabled {
		if len(c.Passkey.RPOrigins) == 0 {
			c.Passkey.RPOrigins = c.TrustedOrigins
		}
		if len(c.Passkey.RPOrigins) == 0 {
			return errors.New("authgo: Passkey exige RPOrigins ou TrustedOrigins (l'origine de ton front)")
		}
		if c.Passkey.RPID == "" {
			if pu, err := url.Parse(c.Passkey.RPOrigins[0]); err == nil {
				c.Passkey.RPID = pu.Hostname()
			}
		}
		if c.Passkey.RPName == "" {
			c.Passkey.RPName = c.Passkey.RPID
		}
		// Le navigateur refuse un RPID qui n'est pas l'hôte de la page ou l'un de ses domaines parents :
		// on le détecte ici plutôt qu'avec une erreur obscure au premier essai.
		for _, o := range c.Passkey.RPOrigins {
			ou, err := url.Parse(o)
			if err != nil || (ou.Scheme != "http" && ou.Scheme != "https") {
				continue // origines d'apps natives (android:apk-key-hash:...) : non vérifiables ici
			}
			if h := ou.Hostname(); h != c.Passkey.RPID && !strings.HasSuffix(h, "."+c.Passkey.RPID) {
				return fmt.Errorf("authgo: Passkey.RPID %q doit être l'hôte de l'origine %q ou l'un de ses domaines parents", c.Passkey.RPID, o)
			}
		}
	}

	if c.OAuth.StoreTokens && len(c.OAuth.TokenEncryptionKey) != 32 {
		return errors.New("authgo: OAuth.TokenEncryptionKey doit faire exactement 32 octets avec StoreTokens")
	}
	for _, k := range c.OAuth.PreviousTokenEncryptionKeys {
		if len(k) != 32 {
			return errors.New("authgo: chaque OAuth.PreviousTokenEncryptionKeys doit faire exactement 32 octets")
		}
	}
	for _, k := range c.TwoFactor.PreviousEncryptionKeys {
		if len(k) != 32 {
			return errors.New("authgo: chaque TwoFactor.PreviousEncryptionKeys doit faire exactement 32 octets")
		}
	}

	seen := map[string]bool{}
	for _, p := range c.OAuth.Providers {
		if err := p.validate(); err != nil {
			return err
		}
		if p.ResponseMode == "form_post" && u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
			return fmt.Errorf("authgo: fournisseur %q (form_post) exige un BaseURL en https : le cookie du flux doit être SameSite=None; Secure", p.ID)
		}
		if seen[p.ID] {
			return errors.New("authgo: fournisseur OAuth en double : " + p.ID)
		}
		seen[p.ID] = true
	}

	if c.Cookie.SameSite == http.SameSiteNoneMode && u.Scheme != "https" {
		return errors.New("authgo: SameSite=None exige un BaseURL en https")
	}
	if ep.RequireEmailVerification && ep.SendVerificationEmail == nil {
		return errors.New("authgo: RequireEmailVerification exige EmailAndPassword.SendVerificationEmail")
	}
	return nil
}
