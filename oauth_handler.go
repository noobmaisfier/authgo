package authgo

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/noobmaisfier/qlx/qt"
)

// POST /sign-in/oauth {provider, callbackURL?, errorCallbackURL?, newUserCallbackURL?}
// → {url} : le client redirige le navigateur vers cette URL.
func (a *Auth) handleOAuthSignIn(w http.ResponseWriter, r *http.Request) error {
	var req oauthStartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	u, err := a.oauthStart(w, r, req, qt.None[UserID]())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, oauthStartResponse{URL: u})
	return nil
}

// POST /link-oauth : lie un fournisseur au compte connecté.
func (a *Auth) handleOAuthLink(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req oauthStartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	u, err := a.oauthStart(w, r, req, qt.Some(sd.User.ID))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, oauthStartResponse{URL: u})
	return nil
}

// oauthCallbackParams : ce que le fournisseur renvoie (dans l'URL pour un GET, dans le corps pour form_post).
type oauthCallbackParams struct {
	State, Code, ProviderError, FormUser string
}

// ticketData est le contenu du billet qui relie le POST form_post à la fin de connexion en GET.
type ticketData struct {
	StateHash          string `json:"s"`
	IsNew              bool   `json:"n"`
	Linked             bool   `json:"l"`
	CallbackURL        string `json:"c"`
	ErrorCallbackURL   string `json:"e"`
	NewUserCallbackURL string `json:"u"`
}

const oauthTicketTTL = 2 * time.Minute

// GET /oauth/callback/{provider} : retour du fournisseur. Toujours une redirection vers le front ;
// en cas d'erreur, l'URL reçoit ?error=CODE.
func (a *Auth) handleOAuthCallback(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	return a.oauthCallback(w, r, oauthCallbackParams{
		State: q.Get("state"), Code: q.Get("code"), ProviderError: q.Get("error"),
	}, false)
}

// POST /oauth/callback/{provider} : retour d'un fournisseur en response_mode=form_post (Apple).
// Requête cross-site : la protection CSRF repose ici sur le state + le cookie de liaison.
func (a *Auth) handleOAuthCallbackPost(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		return ErrInvalidBody
	}
	f := r.PostForm
	return a.oauthCallback(w, r, oauthCallbackParams{
		State: f.Get("state"), Code: f.Get("code"), ProviderError: f.Get("error"), FormUser: f.Get("user"),
	}, true)
}

func (a *Auth) oauthCallback(w http.ResponseWriter, r *http.Request, in oauthCallbackParams, post bool) error {
	p, ok := a.oauth[r.PathValue("provider")]
	if !ok {
		return ErrOAuthProviderNotFound
	}
	if post != (p.ResponseMode == "form_post") {
		return ErrOAuthFlowUnsupported // GET pour un fournisseur form_post, ou POST pour un autre
	}
	c, cookieErr := r.Cookie(a.oauthCookieName)

	// Le state de la requête doit être celui posé dans CE navigateur (sinon login CSRF).
	if in.State == "" || cookieErr != nil || subtle.ConstantTimeCompare([]byte(in.State), []byte(c.Value)) != 1 {
		a.clearOAuthCookie(w, p)
		a.redirectAfter(w, r, post, a.frontURL, "error", ErrInvalidState.Code)
		return nil
	}
	st, err := a.dbConsumeOAuthState(r.Context(), hashToken(in.State))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && st.Provider != p.ID) {
		a.clearOAuthCookie(w, p)
		a.redirectAfter(w, r, post, a.frontURL, "error", ErrInvalidState.Code)
		return nil
	}
	if err != nil {
		return err
	}

	errTarget := firstNonEmpty(st.ErrorCallbackURL, st.CallbackURL, a.frontURL)
	fail := func(code string) error {
		a.clearOAuthCookie(w, p)
		a.redirectAfter(w, r, post, errTarget, "error", code)
		return nil
	}
	if in.ProviderError != "" {
		return fail(ErrOAuthAccessDenied.Code)
	}
	if in.Code == "" {
		return fail(ErrOAuthExchangeFailed.Code)
	}

	res, err := a.oauthResolve(r.Context(), p, st, in.Code, in.FormUser)
	if err != nil {
		errCode := ErrInternal.Code
		var ae *Error
		if errors.As(err, &ae) {
			errCode = ae.Code
		} else {
			a.log.Error("authgo: callback OAuth", "provider", p.ID, "err", err)
		}
		return fail(errCode)
	}

	if post && !res.Linked {
		// Un cookie SameSite=Lax posé en réponse à un POST cross-site est refusé par les navigateurs :
		// la session est donc ouverte par une 2e requête (GET, après redirection), reliée à celle-ci
		// par un billet à usage unique + le cookie de liaison.
		return a.redirectToCompletion(w, r, p, st, res)
	}
	a.clearOAuthCookie(w, p)
	target, err := a.oauthFinish(w, r, st, res)
	if err != nil {
		errCode := ErrInternal.Code
		var ae *Error
		if errors.As(err, &ae) {
			errCode = ae.Code
		} else {
			a.log.Error("authgo: fin de connexion OAuth", "provider", p.ID, "err", err)
		}
		a.redirectAfter(w, r, post, errTarget, "error", errCode)
		return nil
	}
	a.redirectAfter(w, r, post, target, "", "")
	return nil
}

// redirectAfter : 303 après un POST (le navigateur repasse en GET), 302 sinon. key vide : sans paramètre.
func (a *Auth) redirectAfter(w http.ResponseWriter, r *http.Request, post bool, target, key, value string) {
	if key != "" {
		target = addQuery(target, key, value)
	}
	status := http.StatusFound
	if post {
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, target, status)
}

func (a *Auth) redirectToCompletion(w http.ResponseWriter, r *http.Request, p OAuthProvider, st oauthState, res oauthResolved) error {
	raw, hash := newToken()
	data, err := json.Marshal(ticketData{
		StateHash: hashToken(r.PostForm.Get("state")), IsNew: res.IsNew, Linked: res.Linked,
		CallbackURL: st.CallbackURL, ErrorCallbackURL: st.ErrorCallbackURL, NewUserCallbackURL: st.NewUserCallbackURL,
	})
	if err != nil {
		return err
	}
	if err := a.dbInsertTicket(r.Context(), res.UserID, hash, string(data), time.Now().Add(oauthTicketTTL)); err != nil {
		return err
	}
	http.Redirect(w, r, a.apiURL+"/oauth/callback/"+p.ID+"/complete?ticket="+url.QueryEscape(raw), http.StatusSeeOther)
	return nil
}

// GET /oauth/callback/{provider}/complete?ticket=... : 2e temps d'une connexion form_post.
func (a *Auth) handleOAuthComplete(w http.ResponseWriter, r *http.Request) error {
	p, ok := a.oauth[r.PathValue("provider")]
	if !ok {
		return ErrOAuthProviderNotFound
	}
	c, cookieErr := r.Cookie(a.oauthCookieName)
	a.clearOAuthCookie(w, p)

	invalid := func() error {
		http.Redirect(w, r, addQuery(a.frontURL, "error", ErrInvalidState.Code), http.StatusFound)
		return nil
	}
	ticket := r.URL.Query().Get("ticket")
	if ticket == "" || cookieErr != nil {
		return invalid()
	}
	userID, raw, err := a.dbConsumeTicket(r.Context(), hashToken(ticket))
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid()
	}
	if err != nil {
		return err
	}
	var td ticketData
	if json.Unmarshal([]byte(raw), &td) != nil || hashToken(c.Value) != td.StateHash {
		return invalid() // billet utilisé depuis un autre navigateur
	}

	st := oauthState{CallbackURL: td.CallbackURL, ErrorCallbackURL: td.ErrorCallbackURL, NewUserCallbackURL: td.NewUserCallbackURL}
	target, err := a.oauthFinish(w, r, st, oauthResolved{UserID: userID, IsNew: td.IsNew, Linked: td.Linked})
	if err != nil {
		errCode := ErrInternal.Code
		var ae *Error
		if errors.As(err, &ae) {
			errCode = ae.Code
		} else {
			a.log.Error("authgo: fin de connexion OAuth", "provider", p.ID, "err", err)
		}
		http.Redirect(w, r, addQuery(firstNonEmpty(st.ErrorCallbackURL, st.CallbackURL, a.frontURL), "error", errCode), http.StatusFound)
		return nil
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// GET /list-accounts : méthodes de connexion du compte (providerId "credential" = mot de passe).
func (a *Auth) handleListAccounts(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	accounts, err := a.dbListAccounts(r.Context(), sd.User.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, accounts)
	return nil
}

// POST /unlink-account {id}
func (a *Auth) handleUnlinkAccount(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req unlinkAccountRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	// Les tokens doivent être lus avant la suppression de la ligne.
	providerID, tokens, tokErr := a.dbAccountTokensByID(r.Context(), req.ID, sd.User.ID)
	n, err := a.dbDeleteAccount(r.Context(), req.ID, sd.User.ID, a.cfg.PhoneLogin.Enabled, a.cfg.MagicLink.Send != nil)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAccountNotUnlinkable
	}
	// Révocation chez le fournisseur : au mieux. Le déliement a déjà eu lieu, un échec n'y change rien.
	revoked := false
	if tokErr == nil {
		var rerr error
		if revoked, rerr = a.revokeStored(r.Context(), providerID, tokens); rerr != nil {
			a.log.Warn("authgo: révocation chez le fournisseur échouée", "provider", providerID, "user", sd.User.ID, "err", rerr)
		}
	}
	writeJSON(w, http.StatusOK, unlinkAccountResponse{Status: true, Revoked: revoked})
	return nil
}

// POST /link-oauth/id-token {provider, idToken, nonce?} : lie un fournisseur au compte connecté depuis
// une app mobile (équivalent natif de /link-oauth).
func (a *Auth) handleOAuthLinkIDToken(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req idTokenSignInRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	p, ok := a.oauth[req.Provider]
	if !ok {
		return ErrOAuthProviderNotFound
	}
	if p.IDToken == nil {
		return ErrOAuthFlowUnsupported
	}
	claims, err := a.verifyIDToken(r.Context(), p, req.IDToken, req.Nonce)
	if err != nil {
		a.log.Warn("authgo: ID token refusé (liaison)", "provider", p.ID, "err", err)
		return ErrInvalidIDToken
	}
	if err := a.oauthLink(r.Context(), sd.User.ID, p.ID, claims.Subject); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /sign-in/oauth/id-token {provider, idToken, nonce?, name?} : connexion native mobile.
// Fonctionne en mode bearer (renvoie token) comme en mode cookie.
func (a *Auth) handleOAuthIDToken(w http.ResponseWriter, r *http.Request) error {
	var req idTokenSignInRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	p, ok := a.oauth[req.Provider]
	if !ok {
		return ErrOAuthProviderNotFound
	}
	if p.IDToken == nil {
		return ErrOAuthFlowUnsupported
	}
	if req.IDToken == "" {
		return ErrInvalidIDToken
	}
	claims, err := a.verifyIDToken(r.Context(), p, req.IDToken, req.Nonce)
	if err != nil {
		a.log.Warn("authgo: ID token refusé", "provider", p.ID, "err", err)
		return ErrInvalidIDToken
	}

	profile := OAuthProfile{
		ID:            claims.Subject,
		Email:         claims.Email,
		EmailVerified: bool(claims.EmailVerified),
		Name:          firstNonEmpty(claims.Name, strings.TrimSpace(req.Name)),
		Image:         claims.Picture,
	}
	userID, isNew, err := a.oauthSignIn(r.Context(), p.ID, profile)
	if err != nil {
		return err
	}
	user, err := a.dbUserByID(r.Context(), userID)
	if err != nil {
		return err
	}
	if need, err := a.needsTwoFactor(r, user); err != nil {
		return err
	} else if need {
		res, err := a.twoFactorChallenge(w, r, userID)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	}
	token, err := a.startSession(w, r, userID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, authResponse{User: user, Token: token, IsNewUser: isNew})
	return nil
}
