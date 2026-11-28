package authgo

type signUpRequest struct {
	Name        string `json:"name"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	CallbackURL string `json:"callbackURL"` // où renvoyer après clic sur le lien de vérification
}

type signInRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type changePasswordRequest struct {
	CurrentPassword     string `json:"currentPassword"`
	NewPassword         string `json:"newPassword"`
	RevokeOtherSessions bool   `json:"revokeOtherSessions"`
}

type requestPasswordResetRequest struct {
	Email      string `json:"email"`
	RedirectTo string `json:"redirectTo"` // page front qui reçoit ?token=...
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

type sendVerificationRequest struct {
	Email       string `json:"email"`
	CallbackURL string `json:"callbackURL"`
}

// authResponse : Token est non nul uniquement en mode bearer (en-tête X-Auth-Bearer).
type authResponse struct {
	User                 User    `json:"user"`
	Token                *string `json:"token"`
	VerificationRequired bool    `json:"verificationRequired"`
	// TrustedDeviceToken : mode bearer uniquement, après twoFactor.verify({ trustDevice: true }).
	// À renvoyer dans l'en-tête X-Auth-Trusted-Device (le client TypeScript le fait tout seul).
	TrustedDeviceToken *string `json:"trustedDeviceToken,omitempty"`
	IsNewUser          bool    `json:"isNewUser,omitempty"` // connexion ID token : le compte vient d'être créé
}
