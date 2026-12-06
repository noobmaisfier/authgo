package authgo

import "net/http"

// POST /sign-in/phone/send-code {phone, channel?} : répond toujours {status: true}.
func (a *Auth) handlePhoneLoginSend(w http.ResponseWriter, r *http.Request) error {
	var req phoneLoginSendRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.phoneLoginSend(r.Context(), r, req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /sign-in/phone/verify {phone, code, name?} : même réponse qu'une connexion (session ou challenge 2FA).
func (a *Auth) handlePhoneLoginVerify(w http.ResponseWriter, r *http.Request) error {
	var req phoneLoginVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, isNew, err := a.phoneLoginVerify(r.Context(), req)
	if err != nil {
		return err
	}
	return a.writeLogin(w, r, user, isNew)
}
