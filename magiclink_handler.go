package authgo

import "net/http"

// POST /sign-in/magic-link {email, name?, callbackURL?} : répond toujours {status: true}.
func (a *Auth) handleMagicLinkSend(w http.ResponseWriter, r *http.Request) error {
	var req magicLinkSendRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.magicLinkSend(r.Context(), req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /magic-link/verify {token} : appelé par ta page front. Même réponse qu'une connexion (session ou challenge 2FA).
func (a *Auth) handleMagicLinkVerify(w http.ResponseWriter, r *http.Request) error {
	var req magicLinkVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, isNew, err := a.magicLinkVerify(r.Context(), req.Token)
	if err != nil {
		return err
	}
	return a.writeLogin(w, r, user, isNew)
}
