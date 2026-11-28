package authgo

import "net/http"

// POST /two-factor/enable {password?} → {totpURI, secret, backupCodes}
func (a *Auth) handleTwoFactorEnable(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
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
	res, err := a.twoFactorEnable(r.Context(), sd.User)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}

// POST /two-factor/confirm {code} : active la 2FA après le premier code valide.
func (a *Auth) handleTwoFactorConfirm(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req twoFactorCodeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.twoFactorConfirm(r.Context(), sd.User, req.Code); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /two-factor/disable {password?, code?}
func (a *Auth) handleTwoFactorDisable(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
	sd, err := a.requireSession(w, r)
	if err != nil {
		return err
	}
	var req twoFactorDisableRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	if err := a.checkPasswordOrTOTP(r.Context(), sd.User.ID, req.Password, req.Code); err != nil {
		return err
	}
	if err := a.dbDeleteTwoFactor(r.Context(), sd.User.ID); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: true})
	return nil
}

// POST /two-factor/regenerate-backup-codes {password?} → {backupCodes} (les anciens sont invalidés)
func (a *Auth) handleTwoFactorRegenerate(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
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
	codes, err := a.twoFactorRegenerateBackupCodes(r.Context(), sd.User)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, backupCodesResponse{BackupCodes: codes})
	return nil
}

// POST /two-factor/verify {code, backup?, twoFactorToken?} : termine une connexion en attente de 2FA.
func (a *Auth) handleTwoFactorVerify(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
	var req twoFactorVerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	user, token, trusted, err := a.completeTwoFactor(w, r, req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, authResponse{User: user, Token: token, TrustedDeviceToken: trusted})
	return nil
}

// POST /two-factor/send-otp {twoFactorToken?} : envoie un code de secours par email (si SendOTP est configuré).
func (a *Auth) handleTwoFactorSendOTP(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireTwoFactor(); err != nil {
		return err
	}
	var req twoFactorSendOTPRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return err
	}
	sentTo, err := a.sendTwoFactorOTP(r, req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, otpSentResponse{Status: true, SentTo: sentTo})
	return nil
}
