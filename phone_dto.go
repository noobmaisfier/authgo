package authgo

type phoneSendCodeRequest struct {
	Phone    string `json:"phone"`    // format international, ex. +221 77 123 45 67
	Channel  string `json:"channel"`  // "sms" (défaut) ou "whatsapp" si SMS.Channels l'autorise
	Password string `json:"password"` // exigé si le compte a un mot de passe
	Code     string `json:"code"`     // exigé si compte sans mot de passe avec 2FA
}

type phoneVerifyRequest struct {
	Code string `json:"code"`
}
