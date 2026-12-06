package authgo

import "time"

type changeEmailRequest struct {
	NewEmail    string `json:"newEmail"`
	Password    string `json:"password"`    // exigé si le compte a un mot de passe
	Code        string `json:"code"`        // exigé si compte sans mot de passe avec 2FA
	CallbackURL string `json:"callbackURL"` // page front qui reçoit ?token=...
}

type confirmTokenRequest struct {
	Token string `json:"token"`
}

type deleteAccountRequest struct {
	Password    string `json:"password"`
	Code        string `json:"code"`
	CallbackURL string `json:"callbackURL"` // page front de confirmation (avec SendDeleteConfirmation)
}

// deleteAccountResponse : Deleted si le compte est supprimé, ConfirmationSent si un email de confirmation est parti.
type deleteAccountResponse struct {
	Status           bool `json:"status"`
	Deleted          bool `json:"deleted"`
	ConfirmationSent bool `json:"confirmationSent"`
}

// UserExport : tout ce qu'authgo conserve sur un utilisateur, sans aucun secret (ni hash de mot de passe, ni jeton,
// ni clé de passkey, ni secret TOTP). Les données de ton produit s'ajoutent sous "app" (Hooks.ExportData).
type UserExport struct {
	ExportedAt time.Time         `json:"exportedAt"`
	User       User              `json:"user"`
	Accounts   []Account         `json:"accounts"`
	Sessions   []Session         `json:"sessions"`
	Passkeys   []Passkey         `json:"passkeys"`
	TwoFactor  TwoFactorExport   `json:"twoFactor"`
	Messages   []ExportedMessage `json:"messages"`
	App        map[string]any    `json:"app,omitempty"`
}

type TwoFactorExport struct {
	Enabled              bool `json:"enabled"`
	BackupCodesRemaining int  `json:"backupCodesRemaining"`
	TrustedDevices       int  `json:"trustedDevices"`
}

// ExportedMessage : un SMS ou message WhatsApp envoyé à l'utilisateur (date et motif, pas le code).
type ExportedMessage struct {
	Purpose string    `json:"purpose"`
	SentAt  time.Time `json:"sentAt"`
}
