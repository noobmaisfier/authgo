package authgo

import "net/http"

// POST /phone/send-code {phone, password?}
func (a *Auth) handlePhoneSendCode(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req phoneSendCodeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	// Le numéro devient un canal de récupération 2FA : mot de passe exigé s'il y en a un.
	if err := a.checkPasswordIfAny(r.Context(), sd.User.ID, req.Password); err != nil {
		return err
	}
	if err := a.phoneSendCode(r.Context(), sd.User, req.Phone, req.Channel); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /phone/verify {code} : enregistre le numéro sur le compte.
func (a *Auth) handlePhoneVerify(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req phoneVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.phoneVerify(r.Context(), sd.User, req.Code); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /phone/remove {password?}
func (a *Auth) handlePhoneRemove(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req passwordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkPasswordIfAny(r.Context(), sd.User.ID, req.Password); err != nil {
		return err
	}
	if err := a.phoneRemove(r.Context(), sd.User); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}
