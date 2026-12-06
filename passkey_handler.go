package authgo

import (
	"net/http"
	"strings"
	"unicode/utf8"
)

// POST /passkey/register/begin {password?, name?} → {challengeId, options}
func (a *Auth) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req passkeyBeginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	// Ajouter une passkey crée un accès durable : mot de passe exigé (si le compte en a un),
	// pour qu'une session volée ne suffise pas à s'installer un accès permanent.
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	res, err := a.passkeyRegisterBegin(r.Context(), sd.User, req.Name)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// POST /passkey/register/finish {challengeId, credential} → {passkey}
func (a *Auth) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req passkeyFinishRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	pk, err := a.passkeyRegisterFinish(r.Context(), sd.User, req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, passkeyResponse{Passkey: pk})
	return nil
}

// POST /passkey/login/begin → {challengeId, options} (connexion sans identifiant : la passkey désigne le compte)
func (a *Auth) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	res, err := a.passkeyLoginBegin(r.Context())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// POST /passkey/login/finish {challengeId, credential} → {user, token?}
// Pas de 2FA TOTP ensuite : une passkey avec vérification de l'utilisateur est déjà multi-facteur.
func (a *Auth) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	var req passkeyFinishRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, err := a.passkeyLoginFinish(r.Context(), req)
	if err != nil {
		return err
	}
	res, err := a.startPasskeySession(w, r, user)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// GET /passkey/list
func (a *Auth) handlePasskeyList(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	rows, err := a.dbPasskeysByUser(r.Context(), sd.User.ID)
	if err != nil {
		return err
	}
	out := make([]Passkey, 0, len(rows))
	for _, row := range rows {
		pk, err := toPasskey(row)
		if err != nil {
			return err
		}
		out = append(out, pk)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// POST /passkey/rename {id, name}
func (a *Auth) handlePasskeyRename(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req passkeyRenameRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return ErrInvalidName
	}
	n, err := a.dbRenamePasskey(r.Context(), req.ID, sd.User.ID, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPasskeyNotFound
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /passkey/delete {id}
func (a *Auth) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) error {
	if err := a.requirePasskey(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req passkeyDeleteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkStepUp(r.Context(), sd.User, req.Password, req.Code); err != nil {
		return err
	}
	n, err := a.dbDeletePasskey(r.Context(), req.ID, sd.User.ID, a.cfg.PhoneLogin.Enabled, a.cfg.MagicLink.Send != nil)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrPasskeyNotDeletable
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}
