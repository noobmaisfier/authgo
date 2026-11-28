package authgo

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (a *Auth) createSession(ctx context.Context, userID string, r *http.Request) (Session, string, error) {
	raw, hash := newToken()
	s := Session{
		ID:        randomID(),
		UserID:    userID,
		ExpiresAt: time.Now().Add(a.cfg.Session.ExpiresIn),
		IPAddress: strPtr(a.clientIP(r)),
		UserAgent: strPtr(truncate(r.UserAgent(), 255)),
	}
	if err := a.dbInsertSession(ctx, &s, hash); err != nil {
		return Session{}, "", err
	}
	return s, raw, nil
}

// startSession ouvre une session. Client bearer (en-tête X-Auth-Bearer) : le token brut est
// renvoyé et AUCUN cookie n'est posé (un client mobile qui garderait le cookie verrait ses
// requêtes refusées par la protection CSRF). Sinon : cookie HttpOnly. L'ancienne session de
// la requête est supprimée (anti session-fixation).
func (a *Auth) startSession(w http.ResponseWriter, r *http.Request, userID string) (*string, error) {
	if old, _ := a.tokenFromRequest(r); old != "" {
		_ = a.dbDeleteSessionByHash(r.Context(), hashToken(old))
	}
	s, raw, err := a.createSession(r.Context(), userID, r)
	if err != nil {
		return nil, err
	}
	if h := a.cfg.Hooks.OnSessionCreated; h != nil {
		if user, err := a.dbUserByID(r.Context(), userID); err == nil {
			if err := h(r.Context(), SessionEvent{User: user, Session: s}); err != nil {
				a.log.Error("authgo: hook OnSessionCreated", "user", userID, "err", err)
			}
		}
	}
	if r.Header.Get("X-Auth-Bearer") != "" {
		return &raw, nil
	}
	a.setSessionCookie(w, raw, s.ExpiresAt)
	return nil, nil
}

func (a *Auth) tokenFromRequest(r *http.Request) (token string, fromCookie bool) {
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:]), false
	}
	if c, err := r.Cookie(a.cookieName); err == nil {
		return c.Value, true
	}
	return "", false
}

// GetSession renvoie la session de la requête (cookie ou Authorization: Bearer), ou nil.
// Prolonge la session si besoin ; w peut être nil (le cookie n'est alors pas rafraîchi).
func (a *Auth) GetSession(w http.ResponseWriter, r *http.Request) (*SessionData, error) {
	if sd := FromContext(r.Context()); sd != nil {
		return sd, nil
	}
	raw, fromCookie := a.tokenFromRequest(r)
	if raw == "" {
		return nil, nil
	}
	ctx := r.Context()
	hash := hashToken(raw)

	sd, err := a.dbSessionByTokenHash(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		if w != nil && fromCookie {
			a.clearSessionCookie(w)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	now := time.Now()
	if !sd.Session.ExpiresAt.After(now) {
		_ = a.dbDeleteSessionByHash(ctx, hash)
		if w != nil && fromCookie {
			a.clearSessionCookie(w)
		}
		return nil, nil
	}

	if now.Sub(sd.Session.UpdatedAt) > a.cfg.Session.UpdateAge {
		exp := now.Add(a.cfg.Session.ExpiresIn)
		if err := a.dbTouchSession(ctx, sd.Session.ID, exp); err != nil {
			a.log.Error("authgo: prolongation de session", "err", err)
		} else {
			sd.Session.ExpiresAt, sd.Session.UpdatedAt = exp, now
			if w != nil && fromCookie {
				a.setSessionCookie(w, raw, exp)
			}
		}
	}
	return sd, nil
}

func (a *Auth) requireSession(w http.ResponseWriter, r *http.Request) (*SessionData, error) {
	sd, err := a.GetSession(w, r)
	if err != nil {
		return nil, err
	}
	if sd == nil {
		return nil, ErrUnauthorized
	}
	return sd, nil
}

func (a *Auth) setSessionCookie(w http.ResponseWriter, raw string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName,
		Value:    raw,
		Path:     "/",
		Domain:   a.cfg.Cookie.Domain,
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.cfg.Cookie.SameSite,
	})
}

func (a *Auth) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName,
		Value:    "",
		Path:     "/",
		Domain:   a.cfg.Cookie.Domain,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: a.cfg.Cookie.SameSite,
	})
}
