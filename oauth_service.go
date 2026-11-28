package authgo

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const oauthStateTTL = 10 * time.Minute

func (a *Auth) oauthRedirectURI(providerID string) string {
	return a.apiURL + "/oauth/callback/" + providerID
}

// oauthStart prépare un flux : stocke le state + code_verifier, pose le cookie qui lie le
// flux à ce navigateur (anti login-CSRF) et renvoie l'URL d'autorisation du fournisseur.
func (a *Auth) oauthStart(w http.ResponseWriter, r *http.Request, req oauthStartRequest, linkUserID string) (string, error) {
	p, ok := a.oauth[req.Provider]
	if !ok {
		return "", ErrOAuthProviderNotFound
	}
	if p.AuthURL == "" {
		return "", ErrOAuthFlowUnsupported
	}
	var err error
	st := oauthState{Provider: p.ID, LinkUserID: linkUserID}
	if st.CallbackURL, err = a.checkCallbackURL(req.CallbackURL); err != nil {
		return "", err
	}
	if st.ErrorCallbackURL, err = a.checkCallbackURL(req.ErrorCallbackURL); err != nil {
		return "", err
	}
	if st.NewUserCallbackURL, err = a.checkCallbackURL(req.NewUserCallbackURL); err != nil {
		return "", err
	}

	state, stateHash := newToken()
	verifier, _ := newToken() // 43 caractères, conforme à la RFC 7636
	st.CodeVerifier = verifier
	if err := a.dbInsertOAuthState(r.Context(), stateHash, st, time.Now().Add(oauthStateTTL)); err != nil {
		return "", err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     a.oauthCookieName,
		Value:    state,
		Path:     a.cfg.BasePath + "/oauth/callback",
		MaxAge:   int(oauthStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.oauthCookieSameSite(p),
	})

	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	for k, v := range p.AuthParams {
		q.Set(k, v)
	}
	if a.cfg.OAuth.StoreTokens {
		for k, v := range p.OfflineAuthParams {
			q.Set(k, v)
		}
	}
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", a.oauthRedirectURI(p.ID))
	q.Set("scope", strings.Join(p.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	if p.ResponseMode != "" {
		q.Set("response_mode", p.ResponseMode)
	}

	sep := "?"
	if strings.Contains(p.AuthURL, "?") {
		sep = "&"
	}
	return p.AuthURL + sep + q.Encode(), nil
}

// Le retour d'un fournisseur en form_post est un POST cross-site : seul SameSite=None laisse le navigateur
// renvoyer le cookie de liaison.
func (a *Auth) oauthCookieSameSite(p OAuthProvider) http.SameSite {
	if p.ResponseMode == "form_post" {
		return http.SameSiteNoneMode
	}
	return a.cfg.Cookie.SameSite
}

func (a *Auth) clearOAuthCookie(w http.ResponseWriter, p OAuthProvider) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.oauthCookieName,
		Value:    "",
		Path:     a.cfg.BasePath + "/oauth/callback",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.oauthCookieSameSite(p),
	})
}

type oauthTokens struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	Scope        string
	ExpiresIn    int64
}

func (p OAuthProvider) clientSecret() (string, error) {
	if p.ClientSecretFunc != nil {
		return p.ClientSecretFunc()
	}
	return p.ClientSecret, nil
}

// postTokenEndpoint envoie un formulaire au token endpoint du fournisseur et décode la réponse JSON.
func (a *Auth) postTokenEndpoint(ctx context.Context, p OAuthProvider, form url.Values) (oauthTokens, error) {
	secret, err := p.clientSecret()
	if err != nil {
		return oauthTokens{}, err
	}
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", secret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthTokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json") // GitHub répond en x-www-form-urlencoded sans ça
	req.Header.Set("User-Agent", "authgo")

	res, err := a.httpClient.Do(req)
	if err != nil {
		return oauthTokens{}, err
	}
	defer res.Body.Close()

	var body struct {
		AccessToken      string `json:"access_token"`
		RefreshToken     string `json:"refresh_token"`
		IDToken          string `json:"id_token"`
		Scope            string `json:"scope"`
		ExpiresIn        int64  `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body); err != nil {
		return oauthTokens{}, fmt.Errorf("réponse du token endpoint illisible (statut %d): %w", res.StatusCode, err)
	}
	if res.StatusCode >= 300 || (body.AccessToken == "" && body.IDToken == "") {
		return oauthTokens{}, fmt.Errorf("token endpoint (statut %d): %s %s", res.StatusCode, body.Error, body.ErrorDescription)
	}
	return oauthTokens{AccessToken: body.AccessToken, RefreshToken: body.RefreshToken, IDToken: body.IDToken, Scope: body.Scope, ExpiresIn: body.ExpiresIn}, nil
}

func (a *Auth) oauthExchange(ctx context.Context, p OAuthProvider, code, verifier string) (oauthTokens, error) {
	return a.postTokenEndpoint(ctx, p, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.oauthRedirectURI(p.ID)},
		"code_verifier": {verifier},
	})
}

// oauthResolved : résultat d'un retour fournisseur, avant l'ouverture de session.
type oauthResolved struct {
	UserID string
	IsNew  bool
	Linked bool // flux de liaison : aucun nouvel utilisateur, aucune session à ouvrir
}

// profileFromIDToken : profil lu dans l'id_token (vérifié). formUser : champ « user » d'Apple, envoyé une
// seule fois (première autorisation), seule source du nom.
func (a *Auth) profileFromIDToken(ctx context.Context, p OAuthProvider, idToken, formUser string) (OAuthProfile, error) {
	if idToken == "" {
		return OAuthProfile{}, errors.New("id_token absent de la réponse du fournisseur")
	}
	c, err := a.verifyIDToken(ctx, p, idToken, "")
	if err != nil {
		return OAuthProfile{}, err
	}
	prof := OAuthProfile{ID: c.Subject, Email: c.Email, EmailVerified: bool(c.EmailVerified), Name: c.Name, Image: c.Picture}
	if prof.Name == "" && formUser != "" {
		var u struct {
			Name struct {
				First string `json:"firstName"`
				Last  string `json:"lastName"`
			} `json:"name"`
		}
		if json.Unmarshal([]byte(formUser), &u) == nil {
			prof.Name = strings.TrimSpace(u.Name.First + " " + u.Name.Last)
		}
	}
	return prof, nil
}

// oauthResolve échange le code, lit le profil, puis lie ou retrouve/crée l'utilisateur.
func (a *Auth) oauthResolve(ctx context.Context, p OAuthProvider, st oauthState, code, formUser string) (oauthResolved, error) {
	tokens, err := a.oauthExchange(ctx, p, code, st.CodeVerifier)
	if err != nil {
		a.log.Error("authgo: échange OAuth", "provider", p.ID, "err", err)
		return oauthResolved{}, ErrOAuthExchangeFailed
	}
	var profile OAuthProfile
	if p.ProfileFromIDToken {
		profile, err = a.profileFromIDToken(ctx, p, tokens.IDToken, formUser)
	} else {
		profile, err = p.FetchProfile(ctx, a.httpClient, tokens.AccessToken)
	}
	if err != nil || profile.ID == "" {
		a.log.Error("authgo: profil OAuth", "provider", p.ID, "err", err)
		return oauthResolved{}, ErrOAuthProfileFailed
	}

	if st.LinkUserID != "" {
		if err := a.oauthLink(ctx, st.LinkUserID, p.ID, profile.ID); err != nil {
			return oauthResolved{}, err
		}
		a.storeOAuthTokens(ctx, p, profile.ID, tokens)
		return oauthResolved{UserID: st.LinkUserID, Linked: true}, nil
	}
	userID, isNew, err := a.oauthSignIn(ctx, p.ID, profile)
	if err != nil {
		return oauthResolved{}, err
	}
	a.storeOAuthTokens(ctx, p, profile.ID, tokens)
	return oauthResolved{UserID: userID, IsNew: isNew}, nil
}

// oauthFinish ouvre la session (ou le challenge 2FA) et renvoie l'URL de redirection.
func (a *Auth) oauthFinish(w http.ResponseWriter, r *http.Request, st oauthState, res oauthResolved) (string, error) {
	target := firstNonEmpty(st.CallbackURL, a.frontURL)
	if res.Linked {
		return target, nil
	}
	if res.IsNew && st.NewUserCallbackURL != "" {
		target = st.NewUserCallbackURL
	}
	user, err := a.dbUserByID(r.Context(), res.UserID)
	if err != nil {
		return "", err
	}
	if need, err := a.needsTwoFactor(r, user); err != nil {
		return "", err
	} else if need {
		// Pas de session : le front reçoit ?twoFactorRequired=1 et appelle /two-factor/verify
		// (le challenge est déjà dans un cookie).
		if _, err := a.beginTwoFactor(w, r, res.UserID); err != nil {
			return "", err
		}
		return addQuery(target, "twoFactorRequired", "1"), nil
	}
	if _, err := a.startSession(w, r, res.UserID); err != nil {
		return "", err
	}
	return target, nil
}

func (a *Auth) oauthLink(ctx context.Context, userID, providerID, accountID string) error {
	owner, err := a.dbAccountUser(ctx, providerID, accountID)
	if err == nil {
		if owner == userID {
			return nil
		}
		return ErrAccountAlreadyLinked
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return a.dbInsertAccount(ctx, randomID(), userID, providerID, accountID)
}

// oauthSignIn trouve ou crée l'utilisateur correspondant au profil.
//  1. compte fournisseur déjà lié → connexion ;
//  2. email déjà connu → liaison, uniquement si le fournisseur garantit l'email ;
//  3. sinon → création du compte.
func (a *Auth) oauthSignIn(ctx context.Context, providerID string, p OAuthProfile) (userID string, isNew bool, err error) {
	id, err := a.dbAccountUser(ctx, providerID, p.ID)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}

	email, err := normalizeEmail(p.Email)
	if err != nil {
		return "", false, ErrOAuthEmailRequired
	}

	existing, err := a.dbUserByEmail(ctx, email)
	if err == nil {
		if !p.EmailVerified {
			return "", false, ErrAccountNotLinked
		}
		if !existing.EmailVerified {
			if err := a.dbNeutralizeUnverified(ctx, existing.ID); err != nil {
				return "", false, err
			}
		}
		if err := a.dbInsertAccount(ctx, randomID(), existing.ID, providerID, p.ID); err != nil {
			return "", false, err
		}
		return existing.ID, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}

	name := truncateRunes(strings.TrimSpace(p.Name), 100)
	if name == "" {
		name = email[:strings.Index(email, "@")]
	}
	if err := a.beforeUserCreate(ctx, UserDraft{Email: email, Name: name, Method: "oauth:" + providerID}); err != nil {
		return "", false, err
	}
	var image *string
	if len(p.Image) <= 2048 {
		image = strPtr(p.Image)
	}
	user, err := a.dbInsertOAuthUser(ctx, randomID(), name, email, p.EmailVerified, image, randomID(), providerID, p.ID)
	if isUniqueViolation(err) {
		return "", false, ErrUserAlreadyExists
	}
	if err != nil {
		return "", false, err
	}
	if h := a.cfg.Hooks.OnUserCreated; h != nil {
		if err := h(ctx, user); err != nil {
			a.log.Error("authgo: hook OnUserCreated", "user", user.ID, "err", err)
		}
	}
	return user.ID, true, nil
}

func tokenAAD(providerID, accountID string) string { return providerID + ":" + accountID }

// storeOAuthTokensErr chiffre et enregistre les tokens du fournisseur (et libère le bail de rafraîchissement).
func (a *Auth) storeOAuthTokensErr(ctx context.Context, p OAuthProvider, accountID string, t oauthTokens) error {
	key := a.cfg.OAuth.TokenEncryptionKey
	aad := tokenAAD(p.ID, accountID)
	accessEnc, err := encryptSecret(key, aad, []byte(t.AccessToken))
	if err != nil {
		return err
	}
	var refreshEnc *string
	if t.RefreshToken != "" {
		enc, err := encryptSecret(key, aad, []byte(t.RefreshToken))
		if err != nil {
			return err
		}
		refreshEnc = &enc
	}
	var expiresAt *time.Time
	if t.ExpiresIn > 0 {
		e := time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
		expiresAt = &e
	}
	return a.dbStoreAccountTokens(ctx, p.ID, accountID, accessEnc, refreshEnc, expiresAt, t.Scope)
}

// storeOAuthTokens : comme storeOAuthTokensErr, au mieux (si StoreTokens) : une erreur est loggée et
// n'empêche pas la connexion.
func (a *Auth) storeOAuthTokens(ctx context.Context, p OAuthProvider, accountID string, t oauthTokens) {
	if !a.cfg.OAuth.StoreTokens || t.AccessToken == "" {
		return
	}
	if err := a.storeOAuthTokensErr(ctx, p, accountID, t); err != nil {
		a.log.Error("authgo: enregistrement des tokens OAuth", "provider", p.ID, "err", err)
	}
}

// OAuthToken : token d'accès d'un fournisseur pour appeler ses APIs au nom de l'utilisateur.
type OAuthToken struct {
	AccessToken string
	// ExpiresAt est nil quand le fournisseur ne donne pas d'expiration (ex. GitHub).
	ExpiresAt *time.Time
	Scope     string
}

const (
	refreshLease   = 30 * time.Second // durée du bail ; couvre largement le timeout HTTP de 10 s
	refreshWaitMax = 15 * time.Second // attente maximale d'un appelant qui voit un autre rafraîchir
	refreshPoll    = 100 * time.Millisecond
)

func (t storedTokens) fresh() bool {
	return t.ExpiresAt == nil || time.Until(*t.ExpiresAt) > time.Minute
}

// OAuthAccessToken renvoie un token d'accès valide pour cet utilisateur chez ce fournisseur, en le
// rafraîchissant si besoin (refresh token). Exige OAuthConfig.StoreTokens. Usage serveur uniquement.
//
// Sûr en concurrence, y compris entre plusieurs instances de ton serveur : un bail en base garantit qu'un seul
// appelant rafraîchit ; les autres attendent puis reçoivent le token tout frais. Indispensable avec les
// fournisseurs qui font tourner les refresh tokens (chaque refresh token ne sert qu'une fois).
//
// Erreur OAUTH_TOKEN_UNAVAILABLE : aucun token, expiré sans refresh token, ou accès révoqué chez le
// fournisseur (l'utilisateur doit se reconnecter).
func (a *Auth) OAuthAccessToken(ctx context.Context, userID, providerID string) (OAuthToken, error) {
	p, ok := a.oauth[providerID]
	if !ok {
		return OAuthToken{}, ErrOAuthProviderNotFound
	}
	if !a.cfg.OAuth.StoreTokens {
		return OAuthToken{}, ErrOAuthTokenUnavailable
	}
	deadline := time.Now().Add(refreshWaitMax)
	for {
		t, err := a.dbAccountTokens(ctx, userID, providerID)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && t.AccessEnc == nil) {
			return OAuthToken{}, ErrOAuthTokenUnavailable
		}
		if err != nil {
			return OAuthToken{}, err
		}
		if t.fresh() {
			return a.decryptToken(providerID, t)
		}
		if t.RefreshEnc == nil || p.TokenURL == "" {
			return OAuthToken{}, ErrOAuthTokenUnavailable
		}

		got, err := a.dbAcquireRefreshLease(ctx, providerID, t.AccountID, refreshLease)
		if err != nil {
			return OAuthToken{}, err
		}
		if got {
			return a.refreshUnderLease(ctx, p, userID, t.AccountID)
		}
		// Un autre appelant rafraîchit : on attend son résultat au lieu de brûler le refresh token une 2e fois.
		if time.Now().After(deadline) {
			return OAuthToken{}, ErrOAuthTokenUnavailable
		}
		select {
		case <-ctx.Done():
			return OAuthToken{}, ctx.Err()
		case <-time.After(refreshPoll):
		}
	}
}

func (a *Auth) decryptToken(providerID string, t storedTokens) (OAuthToken, error) {
	access, err := decryptSecret(a.cfg.OAuth.TokenEncryptionKey, tokenAAD(providerID, t.AccountID), *t.AccessEnc)
	if err != nil {
		return OAuthToken{}, err
	}
	return OAuthToken{AccessToken: string(access), ExpiresAt: t.ExpiresAt, Scope: t.Scope}, nil
}

// refreshUnderLease : le bail est détenu. On relit l'état (un autre appelant a pu finir entre-temps), puis on
// rafraîchit. Une fois l'appel au fournisseur lancé, le nouveau refresh token existe peut-être déjà chez lui :
// on va donc jusqu'au bout et on l'enregistre même si le contexte de l'appelant est annulé.
func (a *Auth) refreshUnderLease(ctx context.Context, p OAuthProvider, userID, accountID string) (OAuthToken, error) {
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	release := func() {
		if err := a.dbReleaseRefreshLease(work, p.ID, accountID); err != nil {
			a.log.Warn("authgo: libération du bail de rafraîchissement", "provider", p.ID, "err", err)
		}
	}

	t, err := a.dbAccountTokens(work, userID, p.ID)
	if err != nil || t.AccessEnc == nil {
		release()
		if errors.Is(err, pgx.ErrNoRows) || err == nil {
			return OAuthToken{}, ErrOAuthTokenUnavailable
		}
		return OAuthToken{}, err
	}
	if t.fresh() { // déjà rafraîchi par un autre appelant
		release()
		return a.decryptToken(p.ID, t)
	}
	if t.RefreshEnc == nil {
		release()
		return OAuthToken{}, ErrOAuthTokenUnavailable
	}
	key := a.cfg.OAuth.TokenEncryptionKey
	refresh, err := decryptSecret(key, tokenAAD(p.ID, accountID), *t.RefreshEnc)
	if err != nil {
		release()
		return OAuthToken{}, err
	}

	fresh, err := a.postTokenEndpoint(work, p, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(refresh)}})
	if err != nil || fresh.AccessToken == "" {
		a.log.Warn("authgo: rafraîchissement du token OAuth refusé", "provider", p.ID, "user", userID, "err", err)
		release()
		return OAuthToken{}, ErrOAuthTokenUnavailable
	}
	if fresh.Scope == "" {
		fresh.Scope = t.Scope
	}
	// Le refresh token a peut-être tourné : ne jamais perdre le nouveau. Quelques tentatives avant d'abandonner.
	var storeErr error
	for i := 0; i < 3; i++ {
		if storeErr = a.storeOAuthTokensErr(work, p, accountID, fresh); storeErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if storeErr != nil {
		a.log.Error("authgo: enregistrement du token rafraîchi", "provider", p.ID, "user", userID, "err", storeErr)
		release()
		return OAuthToken{}, storeErr
	}
	out := OAuthToken{AccessToken: fresh.AccessToken, Scope: fresh.Scope}
	if fresh.ExpiresIn > 0 {
		e := time.Now().Add(time.Duration(fresh.ExpiresIn) * time.Second)
		out.ExpiresAt = &e
	}
	return out, nil
}

// revokeStored révoque chez le fournisseur les tokens donnés. (false, nil) : rien à révoquer (pas de token
// stocké, ou le fournisseur n'a pas de révocation configurée).
func (a *Auth) revokeStored(ctx context.Context, providerID string, t storedTokens) (bool, error) {
	p, ok := a.oauth[providerID]
	if !ok || (p.RevokeURL == "" && p.RevokeFunc == nil) || (t.AccessEnc == nil && t.RefreshEnc == nil) {
		return false, nil
	}
	key := a.cfg.OAuth.TokenEncryptionKey
	if len(key) != 32 { // StoreTokens désactivé : aucun token n'a pu être stocké
		return false, nil
	}
	aad := tokenAAD(providerID, t.AccountID)
	var req RevokeRequest
	if t.AccessEnc != nil {
		b, err := decryptSecret(key, aad, *t.AccessEnc)
		if err != nil {
			return false, err
		}
		req.AccessToken = string(b)
	}
	if t.RefreshEnc != nil {
		b, err := decryptSecret(key, aad, *t.RefreshEnc)
		if err != nil {
			return false, err
		}
		req.RefreshToken = string(b)
	}
	secret, err := p.clientSecret()
	if err != nil {
		return false, err
	}
	req.ClientID, req.ClientSecret = p.ClientID, secret

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := p.revoke(ctx, a.httpClient, req); err != nil {
		return false, err
	}
	return true, nil
}

// RevokeOAuthAccess révoque chez le fournisseur l'accès donné à ton application (ex. « déconnecter Google
// Merchant ») et efface les tokens stockés ; le compte reste lié pour la connexion. Renvoie false s'il n'y avait
// rien à révoquer. En cas d'échec chez le fournisseur, les tokens sont conservés pour pouvoir réessayer.
func (a *Auth) RevokeOAuthAccess(ctx context.Context, userID, providerID string) (bool, error) {
	if _, ok := a.oauth[providerID]; !ok {
		return false, ErrOAuthProviderNotFound
	}
	t, err := a.dbAccountTokens(ctx, userID, providerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	revoked, err := a.revokeStored(ctx, providerID, t)
	if err != nil {
		return false, err
	}
	if err := a.dbClearAccountTokens(ctx, providerID, t.AccountID); err != nil {
		return revoked, err
	}
	return revoked, nil
}
