package authgo

import (
	"context"
	"net/http"
	"strings"
)

type ctxKey struct{}

// FromContext renvoie la session attachée par Middleware / RequireAuth (nil sinon).
func FromContext(ctx context.Context) *SessionData {
	sd, _ := ctx.Value(ctxKey{}).(*SessionData)
	return sd
}

// Middleware attache la session au contexte si elle existe (n'impose rien).
func (a *Auth) Middleware(next http.Handler) http.Handler { return a.withSession(next, false) }

// RequireAuth répond 401 sans session valide, sinon attache la session au contexte.
func (a *Auth) RequireAuth(next http.Handler) http.Handler { return a.withSession(next, true) }

func (a *Auth) withSession(next http.Handler, required bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sd, err := a.GetSession(w, r)
		if err != nil {
			a.log.Error("authgo: lecture de session", "err", err)
			writeJSON(w, ErrInternal.Status, ErrInternal)
			return
		}
		if sd == nil {
			if required {
				writeJSON(w, ErrUnauthorized.Status, ErrUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sd)))
	})
}

func (a *Auth) isTrusted(originOrURL string) bool {
	_, ok := a.trusted[originOf(originOrURL)]
	return ok
}

// withOrigin applique CORS (origines de confiance) et la protection CSRF.
func (a *Auth) withOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		origin := r.Header.Get("Origin")
		trusted := origin != "" && a.isTrusted(origin)
		if trusted {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			if trusted {
				h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Auth-Bearer, X-Auth-Trusted-Device")
				h.Set("Access-Control-Max-Age", "600")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !a.checkOrigin(r) {
			writeJSON(w, ErrInvalidOrigin.Status, ErrInvalidOrigin)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkOrigin : les requêtes non sûres (POST...) doivent venir d'une origine de confiance.
// Sans en-tête Origin/Referer, on n'accepte que les clients sans cookie (mobile, serveur, bearer).
func (a *Auth) checkOrigin(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return true
	}
	// Retour d'un fournisseur en form_post : POST cross-site légitime, protégé par le state + son cookie.
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/oauth/callback/") {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = originOf(r.Referer())
	}
	if origin == "" {
		for _, name := range []string{a.cookieName, a.twoFactorCookieName, a.oauthCookieName} {
			if _, err := r.Cookie(name); err == nil {
				return false
			}
		}
		return true
	}
	return a.isTrusted(origin)
}
