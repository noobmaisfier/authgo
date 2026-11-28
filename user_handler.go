package authgo

import "net/http"

func (a *Auth) handleUpdateUser(w http.ResponseWriter, r *http.Request) error {
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req updateUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := req.validate(); err != nil {
		return err
	}
	user, err := a.dbUpdateUser(r.Context(), sd.User.ID, req.Name, req.Image)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, userResponse{User: user})
	return nil
}
