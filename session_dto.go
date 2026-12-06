package authgo

import "time"

// Session n'expose jamais le token (seul son hash est en base).
type Session struct {
	ID        SessionID `json:"id"`
	UserID    UserID    `json:"userId"`
	ExpiresAt time.Time `json:"expiresAt"`
	IPAddress *string   `json:"ipAddress"`
	UserAgent *string   `json:"userAgent"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	Current   bool      `json:"current,omitempty"`
}

type SessionData struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

type revokeSessionRequest struct {
	ID SessionID `json:"id"`
}
