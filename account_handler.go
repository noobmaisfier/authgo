package authgo

import (
	"net/http"
)

// POST /change-email {newEmail, password?, callbackURL?}
func (a *Auth) handleChangeEmail(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req changeEmailRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkPasswordIfAny(r.Context(), sd.User.ID, req.Password); err != nil {
		return err
	}
	if err := a.changeEmail(r.Context(), sd.User, req); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /change-email/confirm {token} : appelé par ta page front après le clic de l'utilisateur.
func (a *Auth) handleConfirmChangeEmail(w http.ResponseWriter, r *http.Request) error {
	var req confirmTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, err := a.confirmChangeEmail(r.Context(), req.Token)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, userResponse{User: user})
	return nil
}

// POST /delete-account {password?, callbackURL?}
func (a *Auth) handleDeleteAccount(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req deleteAccountRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	res, err := a.requestDeleteAccount(w, r.Context(), sd, req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// POST /delete-account/confirm {token}
func (a *Auth) handleConfirmDeleteAccount(w http.ResponseWriter, r *http.Request) error {
	var req confirmTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.confirmDeleteAccount(w, r.Context(), req.Token); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, deleteAccountResponse{Status: true, Deleted: true})
	return nil
}

// POST /export-data {password?} : l'export en JSON, à télécharger.
func (a *Auth) handleExportData(w http.ResponseWriter, r *http.Request) error {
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
	exp, err := a.ExportUserData(r.Context(), sd.User.ID)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Disposition", `attachment; filename="export-donnees.json"`)
	writeJSON(w, http.StatusOK, exp)
	return nil
}
