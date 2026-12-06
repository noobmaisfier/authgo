package authgo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// OAuthConfig : fournisseurs OAuth 2.0 (Authorization Code + PKCE).
//
// URL de redirection à déclarer chez chaque fournisseur :
//
//	{BaseURL}{BasePath}/oauth/callback/{id}   ex. https://api.monsaas.com/api/auth/oauth/callback/google
type OAuthConfig struct {
	Providers []OAuthProvider
	// StoreTokens conserve, chiffrés, les tokens d'accès et de rafraîchissement du fournisseur pour que ton
	// backend appelle ses APIs au nom de l'utilisateur : auth.OAuthAccessToken(ctx, userID, "google").
	// Les tokens ne sont jamais exposés par l'API HTTP.
	StoreTokens bool
	// TokenEncryptionKey : 32 octets (AES-256), obligatoire avec StoreTokens. Hors base.
	TokenEncryptionKey []byte
	// PreviousTokenEncryptionKeys : anciennes clés pendant une rotation (voir TwoFactorConfig.PreviousEncryptionKeys).
	PreviousTokenEncryptionKeys [][]byte
	// HTTPClient : client HTTP optionnel pour les appels OAuth et JWKS (défaut : timeout 10 s).
	HTTPClient *http.Client
}

// OAuthProfile est le profil normalisé renvoyé par un fournisseur.
type OAuthProfile struct {
	ID    string // identifiant stable côté fournisseur (sub, id numérique...)
	Email string
	// EmailVerified : le fournisseur garantit que l'email appartient à l'utilisateur.
	// Sans cela, authgo refuse de lier le profil à un compte existant.
	EmailVerified bool
	Name          string
	Image         string
}

// OAuthProvider décrit un fournisseur. Google() et GitHub() le remplissent pour toi ;
// pour un autre fournisseur, renseigne les URLs et FetchProfile.
type OAuthProvider struct {
	ID           string // apparaît dans l'URL de callback ("google", "github", "gitlab"...)
	ClientID     string
	ClientSecret string
	Scopes       []string
	AuthURL      string
	TokenURL     string
	// ResponseMode : "form_post" si le fournisseur renvoie l'utilisateur par un POST (Apple). Voir AppleWeb.
	ResponseMode string
	// ProfileFromIDToken : le profil vient de l'id_token reçu à l'échange (vérifié via IDToken) au lieu de
	// FetchProfile.
	ProfileFromIDToken bool
	// RevokeURL : endpoint de révocation RFC 7009 (Google, Apple) appelé quand un compte est délié ou via
	// RevokeOAuthAccess. Le refresh token est révoqué en priorité, sinon le token d'accès.
	RevokeURL string
	// RevokeFunc : révocation sur mesure (ex. GitHub). Prioritaire sur RevokeURL.
	RevokeFunc func(ctx context.Context, hc *http.Client, r RevokeRequest) error
	// ClientSecretFunc : calcule le secret à chaque échange (ex. JWT signé d'Apple). Prioritaire sur ClientSecret.
	ClientSecretFunc func() (string, error)
	// OfflineAuthParams : paramètres ajoutés à l'URL d'autorisation seulement si OAuthConfig.StoreTokens
	// (ex. "access_type": "offline" chez Google pour recevoir un refresh token).
	OfflineAuthParams map[string]string
	// AuthParams : paramètres supplémentaires de l'URL d'autorisation (ex. "prompt": "select_account").
	AuthParams map[string]string
	// FetchProfile lit le profil avec le token d'accès. hc a un timeout de 10 s.
	FetchProfile func(ctx context.Context, hc *http.Client, accessToken string) (OAuthProfile, error)
	// IDToken active la connexion native mobile (POST /sign-in/oauth/id-token). Optionnel.
	IDToken *IDTokenConfig
}

func (p OAuthProvider) validate() error {
	if p.ID == "" || strings.ContainsAny(p.ID, "/?# ") {
		return errors.New("authgo: OAuthProvider.ID requis (sans espace ni '/')")
	}
	web := p.AuthURL != "" || p.TokenURL != "" || p.FetchProfile != nil || p.ProfileFromIDToken
	if web {
		if p.ClientID == "" || (p.ClientSecret == "" && p.ClientSecretFunc == nil) {
			return fmt.Errorf("authgo: fournisseur %q : ClientID et ClientSecret (ou ClientSecretFunc) requis", p.ID)
		}
		if p.AuthURL == "" || p.TokenURL == "" {
			return fmt.Errorf("authgo: fournisseur %q : AuthURL et TokenURL requis", p.ID)
		}
		if p.FetchProfile == nil && !(p.ProfileFromIDToken && p.IDToken != nil) {
			return fmt.Errorf("authgo: fournisseur %q : FetchProfile (ou ProfileFromIDToken avec IDToken) requis", p.ID)
		}
		if p.ClientSecretFunc != nil {
			if _, err := p.ClientSecretFunc(); err != nil {
				return fmt.Errorf("authgo: fournisseur %q : secret client invalide : %w", p.ID, err)
			}
		}
		if p.ResponseMode != "" && p.ResponseMode != "form_post" {
			return fmt.Errorf("authgo: fournisseur %q : ResponseMode %q non supporté (form_post uniquement)", p.ID, p.ResponseMode)
		}
	}
	if p.IDToken != nil {
		if p.IDToken.JWKSURL == "" || len(p.IDToken.Issuers) == 0 || (p.ClientID == "" && len(p.IDToken.Audiences) == 0) {
			return fmt.Errorf("authgo: fournisseur %q : IDToken exige JWKSURL, Issuers et au moins une audience", p.ID)
		}
	}
	if !web && p.IDToken == nil {
		return fmt.Errorf("authgo: fournisseur %q : ni flux web ni ID token configuré", p.ID)
	}
	return nil
}

// RevokeRequest : ce qu'il faut pour révoquer l'accès d'un utilisateur chez un fournisseur.
type RevokeRequest struct {
	ClientID, ClientSecret    string
	AccessToken, RefreshToken string
}

// githubAPI : base de l'API GitHub (variable pour les tests).
var githubAPI = "https://api.github.com"

// revoke appelle RevokeFunc, ou à défaut l'endpoint RFC 7009. Un token déjà révoqué ou expiré
// (invalid_token) compte comme un succès : l'accès n'existe plus, c'est le but.
func (p OAuthProvider) revoke(ctx context.Context, hc *http.Client, r RevokeRequest) error {
	if p.RevokeFunc != nil {
		return p.RevokeFunc(ctx, hc, r)
	}
	token, hint := r.AccessToken, "access_token"
	if r.RefreshToken != "" {
		token, hint = r.RefreshToken, "refresh_token"
	}
	form := url.Values{"token": {token}, "token_type_hint": {hint}, "client_id": {r.ClientID}, "client_secret": {r.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.RevokeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "authgo")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return nil
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&body)
	if body.Error == "invalid_token" {
		return nil
	}
	return fmt.Errorf("révocation (statut %d) : %s", res.StatusCode, body.Error)
}

// githubRevoke supprime l'autorisation de l'application chez GitHub (tous ses tokens pour cet utilisateur).
func githubRevoke(ctx context.Context, hc *http.Client, r RevokeRequest) error {
	if r.AccessToken == "" {
		return errors.New("token d'accès requis pour révoquer chez GitHub")
	}
	body, _ := json.Marshal(map[string]string{"access_token": r.AccessToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, githubAPI+"/applications/"+url.PathEscape(r.ClientID)+"/grant", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(r.ClientID, r.ClientSecret)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "authgo")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotFound { // 404 : déjà révoqué
		return nil
	}
	return fmt.Errorf("révocation GitHub (statut %d)", res.StatusCode)
}

// Google : OpenID Connect, profil lu via l'endpoint userinfo.
func Google(clientID, clientSecret string) OAuthProvider {
	return OAuthProvider{
		ID:           "google",
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       []string{"openid", "email", "profile"},
		AuthURL:      "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:     "https://oauth2.googleapis.com/token",
		FetchProfile: googleProfile,
		// Ajoute "prompt": "consent" si tu veux un refresh token à CHAQUE connexion (au prix d'un écran de
		// consentement) ; sans lui, Google n'en renvoie un qu'au premier consentement.
		OfflineAuthParams: map[string]string{"access_type": "offline"},
		RevokeURL:         "https://oauth2.googleapis.com/revoke",
		IDToken: &IDTokenConfig{
			Issuers: []string{"https://accounts.google.com", "accounts.google.com"},
			JWKSURL: "https://www.googleapis.com/oauth2/v3/certs",
		},
	}
}

// GitHub : l'email vérifié est lu via /user/emails (scope user:email).
func GitHub(clientID, clientSecret string) OAuthProvider {
	return OAuthProvider{
		ID:           "github",
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       []string{"read:user", "user:email"},
		AuthURL:      "https://github.com/login/oauth/authorize",
		TokenURL:     "https://github.com/login/oauth/access_token",
		FetchProfile: githubProfile,
		RevokeFunc:   githubRevoke,
	}
}

// flexBool accepte true/false et "true"/"false" (certains fournisseurs renvoient des chaînes).
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	*b = flexBool(strings.Trim(string(data), `"`) == "true")
	return nil
}

func googleProfile(ctx context.Context, hc *http.Client, token string) (OAuthProfile, error) {
	var u struct {
		Sub           string   `json:"sub"`
		Email         string   `json:"email"`
		EmailVerified flexBool `json:"email_verified"`
		Name          string   `json:"name"`
		Picture       string   `json:"picture"`
	}
	if err := getJSON(ctx, hc, "https://openidconnect.googleapis.com/v1/userinfo", token, &u); err != nil {
		return OAuthProfile{}, err
	}
	return OAuthProfile{ID: u.Sub, Email: u.Email, EmailVerified: bool(u.EmailVerified), Name: u.Name, Image: u.Picture}, nil
}

func githubProfile(ctx context.Context, hc *http.Client, token string) (OAuthProfile, error) {
	var u struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := getJSON(ctx, hc, githubAPI+"/user", token, &u); err != nil {
		return OAuthProfile{}, err
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := getJSON(ctx, hc, githubAPI+"/user/emails", token, &emails); err != nil {
		return OAuthProfile{}, err
	}

	p := OAuthProfile{ID: strconv.FormatInt(u.ID, 10), Name: firstNonEmpty(u.Name, u.Login), Image: u.AvatarURL}
	for _, e := range emails { // email principal vérifié en priorité, sinon n'importe quel email vérifié
		if !e.Verified {
			continue
		}
		if e.Primary {
			p.Email, p.EmailVerified = e.Email, true
			break
		}
		if p.Email == "" {
			p.Email, p.EmailVerified = e.Email, true
		}
	}
	return p, nil
}

// getJSON : GET authentifié par Bearer, réponse JSON limitée à 1 Mo.
func getJSON(ctx context.Context, hc *http.Client, url, accessToken string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "authgo")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s : statut %d", url, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}
