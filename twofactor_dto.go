package authgo

type passwordRequest struct {
	Password string `json:"password"` // exigé si le compte a un mot de passe
	Code     string `json:"code"`     // exigé si compte sans mot de passe avec 2FA
}

type twoFactorDisableRequest struct {
	Password string `json:"password"` // exigé si le compte a un mot de passe
	Code     string `json:"code"`     // exigé si le compte n'a pas de mot de passe (TOTP)
}

type twoFactorCodeRequest struct {
	Code string `json:"code"`
}

type twoFactorVerifyRequest struct {
	Code   string `json:"code"`
	Backup bool   `json:"backup"` // true : Code est un code de secours
	// OTP : Code est le code reçu par email (voir /two-factor/send-otp).
	OTP bool `json:"otp"`
	// TrustDevice : ne plus demander de code sur cet appareil pendant TrustDeviceExpiresIn.
	TrustDevice bool `json:"trustDevice"`
	// TwoFactorToken : mode bearer uniquement (en mode cookie, le challenge est dans un cookie).
	TwoFactorToken string `json:"twoFactorToken"`
}

type twoFactorSendOTPRequest struct {
	TwoFactorToken string `json:"twoFactorToken"` // mode bearer uniquement
	Channel        string `json:"channel"`        // "email" ou "sms" ; défaut : email, sinon sms
}

type otpSentResponse struct {
	Status bool   `json:"status"`
	SentTo string `json:"sentTo,omitempty"` // destination masquée, à afficher à l'utilisateur
}

type twoFactorSetupResponse struct {
	TotpURI     string   `json:"totpURI"` // à afficher en QR code
	Secret      string   `json:"secret"`  // saisie manuelle
	BackupCodes []string `json:"backupCodes"`
}

type backupCodesResponse struct {
	BackupCodes []string `json:"backupCodes"`
}

// Renvoyé à la place de authResponse quand le compte a la 2FA : aucune session n'est ouverte
// et aucune donnée utilisateur n'est divulguée avant la vérification du code.
type twoFactorRequiredResponse struct {
	TwoFactorRequired bool    `json:"twoFactorRequired"`
	TwoFactorToken    *string `json:"twoFactorToken,omitempty"` // mode bearer uniquement
}
