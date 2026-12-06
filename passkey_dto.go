package authgo

import (
	"encoding/json"
	"time"
)

type passkeyBeginRequest struct {
	Password string `json:"password"` // exigé si le compte a un mot de passe (enregistrement)
	Code     string `json:"code"`     // exigé si compte sans mot de passe avec 2FA
	Name     string `json:"name"`     // nom affiché ("iPhone de Fatou"), enregistrement uniquement
}

// passkeyBeginResponse : Options est à passer à navigator.credentials.create()/get() (champs binaires
// en base64url : le client TypeScript fait la conversion).
type passkeyBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Options     any    `json:"options"`
}

type passkeyFinishRequest struct {
	ChallengeID string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"` // résultat de navigator.credentials.create()/get() en JSON
}

// Passkey : une clé d'accès enregistrée.
type Passkey struct {
	ID         PasskeyID  `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	// DeviceType : "multiDevice" (synchronisée : iCloud, Google...) ou "singleDevice" (liée à l'appareil).
	DeviceType string `json:"deviceType"`
	BackedUp   bool   `json:"backedUp"`
}

type passkeyResponse struct {
	Passkey Passkey `json:"passkey"`
}

type passkeyRenameRequest struct {
	ID       PasskeyID `json:"id"`
	Name     string    `json:"name"`
	Password string    `json:"password"`
	Code     string    `json:"code"`
}

type passkeyDeleteRequest struct {
	ID       PasskeyID `json:"id"`
	Password string    `json:"password"`
	Code     string    `json:"code"`
}
