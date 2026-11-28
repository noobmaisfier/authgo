package authgo

import "net/http"

func (a *Auth) handleGetSession(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.GetSession(w, r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, sd) // null si pas de session
	return nil
}

func (a *Auth) handleSignOut(w http.ResponseWriter, r *http.Request) error {
	if raw, _ := a.tokenFromRequest(r); raw != "" {
		if err := a.dbDeleteSessionByHash(r.Context(), hashToken(raw)); err != nil {
			return err
		}
	}
	a.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) handleListSessions(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	sessions, err := a.dbListSessions(r.Context(), sd.User.ID)
	if err != nil {
		return err
	}
	for i := range sessions {
		sessions[i].Current = sessions[i].ID == sd.Session.ID
	}
	writeJSON(w, http.StatusOK, sessions)
	return nil
}

func (a *Auth) handleRevokeSession(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req revokeSessionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	n, err := a.dbDeleteSession(r.Context(), req.ID, sd.User.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSessionNotFound
	}
	if req.ID == sd.Session.ID {
		a.clearSessionCookie(w)
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

func (a *Auth) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	if err := a.dbDeleteOtherSessions(r.Context(), sd.User.ID, sd.Session.ID); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}
