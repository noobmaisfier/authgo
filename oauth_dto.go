package authgo

import (
	"time"

	"github.com/noobmaisfier/qlx/qt"
)

type oauthStartRequest struct {
	Provider           string `json:"provider"`
	CallbackURL        string `json:"callbackURL"`        // où revenir après succès
	ErrorCallbackURL   string `json:"errorCallbackURL"`   // où revenir en cas d'erreur (?error=CODE)
	NewUserCallbackURL string `json:"newUserCallbackURL"` // où envoyer un nouvel utilisateur (onboarding)
	Password           string `json:"password"`           // step-up pour /link-oauth
	Code               string `json:"code"`               // step-up TOTP pour /link-oauth (sans mot de passe avec 2FA)
}

type idTokenSignInRequest struct {
	Provider string `json:"provider"`
	IDToken  string `json:"idToken"`
	// Nonce : celui passé au SDK Google/Apple côté app (recommandé : lie le token à cette tentative).
	Nonce string `json:"nonce"`
	// Name : Apple ne met pas le nom dans le token, l'app le reçoit une seule fois.
	Name     string `json:"name"`
	Password string `json:"password"` // step-up pour /link-oauth/id-token
	Code     string `json:"code"`     // step-up TOTP pour /link-oauth/id-token (sans mot de passe avec 2FA)
}

type oauthStartResponse struct {
	URL string `json:"url"`
}

type oauthState struct {
	Provider           string
	CodeVerifier       string
	CallbackURL        string
	ErrorCallbackURL   string
	NewUserCallbackURL string
	LinkUserID         qt.Null[UserID] // défini : liaison à un compte connecté, pas une connexion
}

// Account : une méthode de connexion (providerId "credential" = mot de passe).
type Account struct {
	ID         AccountID `json:"id"`
	ProviderID string    `json:"providerId"`
	CreatedAt  time.Time `json:"createdAt"`
}

type unlinkAccountRequest struct {
	ID       AccountID `json:"id"`
	Password string    `json:"password"`
	Code     string    `json:"code"`
}

// unlinkAccountResponse : Revoked indique si l'accès a aussi été révoqué chez le fournisseur
// (faux sans OAuth.StoreTokens, sans endpoint de révocation, ou si le fournisseur n'a pas répondu).
type unlinkAccountResponse struct {
	Status  bool `json:"status"`
	Revoked bool `json:"revoked"`
}
