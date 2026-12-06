package authgo

type phoneLoginSendRequest struct {
	Phone   string `json:"phone"`   // format international, ex. +221 77 123 45 67
	Channel string `json:"channel"` // "sms" (défaut) ou "whatsapp" si SMS.Channels l'autorise
}

type phoneLoginVerifyRequest struct {
	Phone string `json:"phone"`
	Code  string `json:"code"`
	Name  string `json:"name"` // utilisé si le compte est créé par cette connexion (AutoSignUp)
}
