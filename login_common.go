package authgo

import "net/http"

// writeLogin termine une connexion réussie : challenge 2FA si le compte l'exige (et que l'appareil n'est pas de
// confiance), sinon ouverture de la session. isNew : le compte vient d'être créé par cette connexion.
func (a *Auth) writeLogin(w http.ResponseWriter, r *http.Request, user User, isNew bool) error {
	need, err := a.needsTwoFactor(r, user)
	if err != nil {
		return err
	}
	if need {
		res, err := a.twoFactorChallenge(w, r, user.ID)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, res)
		return nil
	}
	token, err := a.startSession(w, r, user.ID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, authResponse{User: user, Token: token, IsNewUser: isNew})
	return nil
}
