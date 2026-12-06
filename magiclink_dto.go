package authgo

type magicLinkSendRequest struct {
	Email       string `json:"email"`
	Name        string `json:"name"`        // utilisé si le compte est créé par ce lien (AutoSignUp)
	CallbackURL string `json:"callbackURL"` // page front qui reçoit ?token=... (défaut : {origine}/magic-link)
}

type magicLinkVerifyRequest struct {
	Token string `json:"token"`
}
